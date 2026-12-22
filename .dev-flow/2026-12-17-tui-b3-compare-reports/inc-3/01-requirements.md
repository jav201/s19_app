# Requirements, TUI Design 0.8.0 Batch 3, increment 3

## User stories

**US-TB3-3.** As a calibration engineer auditing relocated A2L symbols and MAC coverage across multiple flash and RAM banks, I want a bank-clustered ECU address minimap with bracket bank navigation, greyscale-distinct MAC diff glyphs, aligned A/B mirrors, and readable Delta and Offset columns at narrow and wide widths, so that outliers never crush flash maps and monochrome terminals stay readable.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB3.8 | When A2L Compare or Full Cal Compare displays symbols spanning widely separated ECU memory regions, the system shall cluster addresses into distinct labeled banks with proportional per-bank resolution and support bracket key navigation across banks without clipping at 80x24, 104x30, 120x34, or 200x44. [US-TB3-3] | 6/6 bank clustering, outlier resolution, bracket navigation, and viewport fit checks pass | a mutant that projects all symbol addresses onto one linear span collapsing Flash symbols into a single bin beside a RAM outlier |
| R-TB3.9 | When MAC Compare renders its summary hero bar and side-by-side tables across 80x24, 104x30, 120x34, and 200x44 terminals, the system shall distinguish all six diff classes using pairwise-distinct greyscale glyphs, fit every hero line within available width without clipping line two in narrow mode, stack tables vertically below 110 panel columns so Address B and Offset remain readable, and cap desktop input widths. [US-TB3-3] | 6/6 MAC greyscale glyph ramp, narrow hero fit, vertical split Offset visibility, and desktop input cap checks pass | a mutant that uses uniform solid block glyphs for every MAC diff class or leaves MAC tables side-by-side at 80x24 clipping Offset |
| R-TB3.10 | When A2L Compare renders the symbol picker and Baseline A versus Candidate B mirrors across 80x24, 104x30, 120x34, and 200x44 terminals, the system shall align Baseline A and Candidate B field and block lines vertically in lockstep, keep the Delta column readable at all four widths by stacking picker above mirrors below 110 panel columns and widening the picker at 120 columns, and cap desktop input widths. [US-TB3-3] | 6/6 A2L mirror line-count parity, lockstep field alignment, readable Delta column, and wide input cap checks pass | a mutant that omits matching block-diff lines on Baseline A causing vertical mirror drift or leaves all three panes horizontal at 80x24 clipping Delta |
| R-TB3.11 | When A2L Compare, MAC Compare, and Full Cal Compare render filter strips, scroll containers, and the Full Cal minimap strip, the system shall enable horizontal overflow scrolling on narrow filter bars with non-zero search input width, provide distinct focus styling on selected chips and mirror scrolls, keep the Full Cal Export button visible at 120x34 and 200x44, and introduce zero raw hex color literals. [US-TB3-3] | 5/5 filter scroll, focus delta, Full Cal minimap clearance, and strict zero-hex lint checks pass | a mutant that omits horizontal overflow scroll on A2L or MAC filter bars or adds a raw hex literal in Batch 3 CSS |

## Slice

| Function | File | Requirements |
|---|---|---|
| `EcuBankCluster` | `s19_app/tui/screens_directionb/a2l_compare.py` | R-TB3.8 |
| `build_ecu_bank_minimap` | `s19_app/tui/screens_directionb/a2l_compare.py` | R-TB3.8 |
| `A2lComparePanel.compose` | `s19_app/tui/screens_directionb/a2l_compare.py` | R-TB3.10 |
| `A2lComparePanel.on_key` | `s19_app/tui/screens_directionb/a2l_compare.py` | R-TB3.8 |
| `A2lComparePanel._apply_width_class` | `s19_app/tui/screens_directionb/a2l_compare.py` | R-TB3.10 |
| `A2lComparePanel._render_address_map` | `s19_app/tui/screens_directionb/a2l_compare.py` | R-TB3.8 |
| `A2lComparePanel.action_prev_bank` | `s19_app/tui/screens_directionb/a2l_compare.py` | R-TB3.8 |
| `A2lComparePanel.action_next_bank` | `s19_app/tui/screens_directionb/a2l_compare.py` | R-TB3.8 |
| `A2lComparePanel._populate_table` | `s19_app/tui/screens_directionb/a2l_compare.py` | R-TB3.10 |
| `A2lComparePanel._build_mirror_side` | `s19_app/tui/screens_directionb/a2l_compare.py` | R-TB3.10 |
| `MacComparePanel._apply_width_class` | `s19_app/tui/screens_directionb/mac_compare.py` | R-TB3.9 |
| `MacComparePanel.on_resize` | `s19_app/tui/screens_directionb/mac_compare.py` | R-TB3.9 |
| `MacComparePanel._render_hero` | `s19_app/tui/screens_directionb/mac_compare.py` | R-TB3.9 |
| `MacComparePanel._populate_tables` | `s19_app/tui/screens_directionb/mac_compare.py` | R-TB3.9 |
| `FullCalComparePanel.compose` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.8, R-TB3.11 |
| `FullCalComparePanel.on_key` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.8 |
| `FullCalComparePanel.on_resize` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.8 |
| `FullCalComparePanel._render_bank_minimap` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.8 |
| `FullCalComparePanel.action_prev_bank` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.8 |
| `FullCalComparePanel.action_next_bank` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.8 |
| `FullCalComparePanel.action_copy_highlighted_row` | `s19_app/tui/screens_directionb/full_cal_compare.py` | R-TB3.8 |
| `b3_u3_minimap_and_a2l_mac_css` | `s19_app/tui/styles.tcss` | R-TB3.8, R-TB3.9, R-TB3.10, R-TB3.11 |
