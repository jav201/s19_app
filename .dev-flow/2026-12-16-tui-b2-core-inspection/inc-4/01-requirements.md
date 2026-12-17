# Requirements, TUI Design 0.8.0 Batch 2, increment 4

## User stories

**US-TB2-3.** As an operator inspecting firmware images in Workspace, I want 1-row compact hex toolbars across every hex pane, honest valid/invalid range markers (`✓`/`✗`), glanceable coverage bars and loader metrics, and deterministic keyboard focus, so that maximum screen height goes to live memory bytes without misreporting corrupt ranges.

**US-TB2-4.** As an engineer jumping between Memory Map, A2L Explorer, MAC View, Issues Report, and Hex View, I want a synchronized 1-row live Byte Decoder & Address Breadcrumb ribbon showing `u8 / u16LE / u32LE / f32 / ASCII`, the matching A2L/MAC symbol, and a 1-key Back jump to the origin screen, so that cross-surface inspection feels like one linked debugger.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB2.11 | When the Workspace, A2L Explorer, or MAC View displays hex or page control bars, the system shall render every control input and button on a single compact row with distinct input backgrounds and hide redundant inner hex title labels so each hex viewport gains vertical room without clipping controls across 80x24, 104x24, and 120x34 terminals. [US-TB2-3] | 6/6 compact hex and MAC toolbar geometry checks pass | a mutant that removes compact styling from hex control bars causing multi-row toolbar inflation |
| R-TB2.12 | When Workspace displays loaded sections, coverage telemetry, or context panels, the system shall paint a red cross glyph for invalid ranges and a green check for valid ranges, render a non-zero-floored coverage microbar with severity-colored counts in the stats block, land initial loaded focus deterministically on a visible non-input widget, and show a zero-shift high-contrast focus cue on the context scroll container. [US-TB2-3] | 6/6 Workspace validity glyph, stats meter, and focus checks pass | a mutant that hardcodes a green check glyph for invalid ranges on Workspace |
| R-TB2.13 | When the Workspace or A2L hex pane renders, unhides, or resizes across the 82-column interior threshold, the system shall select the adaptive 8-byte or 16-byte stride for each scroll container so hex rows render wrap-free 49-cell lines at narrow widths and 81-cell lines on wide desktops. [US-TB2-3] | 6/6 Workspace and A2L adaptive hex stride checks pass | a mutant that omits adaptive stride forwarding in Workspace or A2L hex rendering causing 81-cell wrapping |
| R-TB2.14 | When a memory address is focused in Workspace Hex View or opened from another inspection screen, the system shall display a single-row live byte decoder showing u8, u16LE, u32LE, f32, ASCII, and any markup-safe matching A2L or MAC symbol alongside a compact Back button that returns to the recorded origin screen and clears across file reloads. [US-TB2-4] | 8/8 live byte decoder and origin Back breadcrumb checks pass | a mutant that omits live byte decoding or fails to return to the recorded origin screen on Back |

## Slice

| Function | File | Requirements |
|---|---|---|
| `ComposeScreensMixin._compose_screen_workspace` | `s19_app/tui/app/compose_screens.py` | R-TB2.11, R-TB2.14 |
| `ComposeScreensMixin._compose_a2l_hex_pane` | `s19_app/tui/app/compose_screens.py` | R-TB2.11, R-TB2.13 |
| `ComposeScreensMixin._compose_screen_mac` | `s19_app/tui/app/compose_screens.py` | R-TB2.11 |
| `build_workspace_stats_text` | `s19_app/tui/app/workspace_view.py` | R-TB2.12 |
| `format_byte_decoder_ribbon` | `s19_app/tui/app/workspace_view.py` | R-TB2.14 |
| `resolve_symbol_at_address` | `s19_app/tui/app/workspace_view.py` | R-TB2.14 |
| `AddressDecoderBar` | `s19_app/tui/app/workspace_view.py` | R-TB2.13, R-TB2.14 |
| `WorkspaceViewMixin.update_sections` | `s19_app/tui/app/workspace_view.py` | R-TB2.12 |
| `WorkspaceViewMixin._ensure_workspace_focus` | `s19_app/tui/app/workspace_view.py` | R-TB2.12 |
| `WorkspaceViewMixin._record_nav_origin` | `s19_app/tui/app/workspace_view.py` | R-TB2.14 |
| `WorkspaceViewMixin._update_address_decoder` | `s19_app/tui/app/workspace_view.py` | R-TB2.14 |
| `WorkspaceViewMixin.on_memory_map_panel_open_in_hex_requested` | `s19_app/tui/app/workspace_view.py` | R-TB2.14 |
| `WorkspaceViewMixin.on_address_decoder_bar_back_requested` | `s19_app/tui/app/workspace_view.py` | R-TB2.14 |
| `_AdaptiveHexScroll` | `s19_app/tui/app/hex_view.py` | R-TB2.13 |
| `HexViewMixin._hex_target_stride` | `s19_app/tui/app/hex_view.py` | R-TB2.13 |
| `HexViewMixin._refresh_workspace_hex_for_viewport` | `s19_app/tui/app/hex_view.py` | R-TB2.13 |
| `HexViewMixin._refresh_alt_hex_for_viewport` | `s19_app/tui/app/hex_view.py` | R-TB2.13 |
| `HexViewMixin.update_hex_view` | `s19_app/tui/app/hex_view.py` | R-TB2.13, R-TB2.14 |
| `HexViewMixin.update_alt_hex_view` | `s19_app/tui/app/hex_view.py` | R-TB2.13 |
| `workspace_compact_and_decoder_css` | `s19_app/tui/styles.tcss` | R-TB2.11, R-TB2.12, R-TB2.14 |
