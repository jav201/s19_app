# Requirements, TUI Design 0.8.0 Batch 2, increment 1

## User stories

**US-TB2-1.** As an automotive calibration engineer inspecting MAC files over `80x24` SSH splits and `120x34` desktops, I want the MAC View to stack cleanly at narrow widths without crushing the records table, adapt hex lines cleanly between 8 and 16 bytes with zero wrapping, and render WCAG AA Calm Dark status styles and honest non-zero coverage bars, so that every MAC record and memory byte is readable at any terminal width.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB2.1 | When the hex renderer formats a memory window with compact 8-byte stride, the system shall emit aligned 8-byte hex and ASCII rows of 49 display cells with accurate focus markers, search highlights, MAC overlays, and byte-kind styles without rebuilding precomputed row bases. [US-TB2-1] | 4/4 compact 8-byte hex rendering checks pass | a mutant that ignores compact 8-byte stride and always emits 81-cell 16-byte rows |
| R-TB2.2 | When selecting adaptive hex row stride for a viewport width, the system shall return 8 bytes per row for interior widths below 82 columns and 16 bytes per row for interior widths of at least 82 columns or unmeasured widths. [US-TB2-1] | 4/4 adaptive stride boundary checks pass | a mutant that always returns 16 bytes per row regardless of interior width |
| R-TB2.3 | While the terminal width is below 104 columns on the MAC View, the system shall apply the compact width regime stacking the MAC records pane above the MAC hex pane so both panes receive full width with zero zero-area widgets and zero horizontal crushing, preserving the horizontal side-by-side floor at 119 columns and above. [US-TB2-1] | 3/3 MAC layout width regimes (80, 119-120, 250) pass | a mutant that omits compact vertical stacking below 104 columns leaving the records pane crushed at 80x24 |
| R-TB2.4 | When the MAC hex pane renders or resizes across 80x24, 120x34, and wide desktop terminals, the system shall pass the live adaptive byte stride to the hex renderer so rendered hex rows never wrap inside the scroll viewport at 80x24 or 120x34 and expand to 16-byte rows at 82 or more interior columns. [US-TB2-1] | 3/3 viewports (80x24, 120x34, 250x40) render zero wrapped hex lines | a mutant that omits adaptive stride forwarding in MAC hex view causing 81-cell lines to double-wrap at 120x34 |

## Slice

| Function | File | Requirements |
|---|---|---|
| `adaptive_hex_bytes_per_row` | `s19_app/render/hexview.py` | R-TB2.2 |
| `render_hex_view_text` | `s19_app/render/hexview.py` | R-TB2.1 |
| `NavigationMixin._apply_width_regime` | `s19_app/tui/app/navigation.py` | R-TB2.3 |
| `NavigationMixin.action_show_screen` | `s19_app/tui/app/navigation.py` | R-TB2.4 |
| `NavigationMixin._refresh_mac_hex_for_viewport` | `s19_app/tui/app/navigation.py` | R-TB2.4 |
| `NavigationMixin.on_resize` | `s19_app/tui/app/navigation.py` | R-TB2.3, R-TB2.4 |
| `MacViewMixin.update_mac_hex_view` | `s19_app/tui/app/mac_view.py` | R-TB2.4 |
| `mac_narrow_stack_css` | `s19_app/tui/styles.tcss` | R-TB2.3 |
