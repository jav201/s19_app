# Requirements, TUI Design 0.8.0 Batch 4, increment 4

## User stories

**US-TB4-4.** As a firmware engineer designing ECU CRCs in CRC Designer (`0`), I want a compact parameter bench with 1-row compact selectors, greyscale-safe Calm Dark Reflection toggles, `ch`-matched fields, an unclipped `store` hero line with a live on-image stored-word comparator (Upgrade U4), a visible JSON preview at desktop widths, and KeyBar shortcuts, so that CRC tuning never clips or hides output bytes.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB4.13 | When CRC Designer lays out across 80x24, 104x30, 120x34, and 200x44 viewports, the system shall compose all six option selectors in single-row compact mode, tighten bench vertical padding so the JSON preview sits visibly inside the viewport without scrolling at 120x34 and 200x44, keep the narrow coverage hero at least 5 outer rows tall so the store line stays unclipped at 80x24 and 104x30, apply width-appropriate caps to numeric, hex, and text fields with zero horizontal clipping, and preserve all standing selector and 3-column bench widget contracts. [US-TB4-4] | 6/6 compact 1-row selector height, above-the-fold JSON preview at 120x34 and 200x44, unclipped 3-line hero at 80x24 and 104x30, field width-cap and zero-clipping across 4 sizes, 3-column bench ancestry, and strict lint checks pass | a mutant that leaves selectors at 3 rows pushing JSON preview off-screen at 120x34, restores narrow hero max-height 4 clipping the store line, or drops wide field caps |
| R-TB4.14 | When CRC Designer displays Reflection toggles and parameter validation state, the system shall keep both Reflection switches on one row styled with Calm Dark accent and muted tokens without verdict green, paint synchronized non-markup `[on]` or `[off]` state badges beside each switch across preset changes, loads, and toggles, and surface malformed-parameter errors or preset-modified dirty status in a single non-markup inline status bar included in the recompute markup census instead of repeating identical error strings across four surfaces. [US-TB4-4] | 6/6 Calm Dark switch styling, synchronized `[on]`/`[off]` state badges on seed/preset/toggle, single inline error display on invalid hex without 4-surface spam, preset-dirty indicator toggle, `_RECOMPUTE_SURFACE_IDS` `markup=False` C-17 census membership, and literal rendering of hostile parameter text checks pass | a mutant that leaves reflection switches unbadged or out of sync on toggle, repeats invalid-parameter text across all 4 surfaces, or drops `markup=False` on the status bar |
| R-TB4.15 | When CRC Designer is active and visible with no covering modal, the system shall bind `alt+s` to save template, `alt+l` to load template, `[` to select the previous preset, and `]` to select the next preset on the CRC panel, expose all four owned bindings in the CRC Designer window key table so the bottom KeyBar and Help modal list them, and guard preset cycling against intercepting text widgets, open selector overlays, hidden screens, or covering modals. [US-TB4-4] | 7/7 `WINDOW_KEYS` registry and live KeyBar paint, Help modal key-block parity, live `]`/`[` preset cycling wrapping across presets, `alt+s`/`alt+l` live actions, text-widget `[` typing preservation, hidden-screen guard, and active-modal guard checks pass | a mutant that omits any of the 4 bindings from panel or key table, hijacks `[` while typing inside a text widget, or fires preset cycling while hidden or behind a modal |
| R-TB4.16 | When a firmware image is loaded in CRC Designer and coverage computation produces a non-refused store word, the system shall read the target output address span read-only from the loaded image without mutating image bytes and append a four-state glyph-primary stored-word comparison onto the hero store line indicating image match, image mismatch with actual hex bytes, partial mapped bytes, or unmapped coverage, and keep refusal lines free of store bytes. [US-TB4-4] | 7/7 matching-bytes `✓ match`, mismatching-bytes `✗ img <HEX>` with actual bytes, partial-mapped `◐ partial`, unmapped-address `○ unmapped`, endianness sensitivity, abort-refusal clean preservation, and zero `mem_map` mutation checks pass | a mutant that skips reading the on-image bytes, reports match on mismatching bytes, collapses partial coverage into unmapped, emits comparator bytes on an abort refusal, or mutates `mem_map` |

## Slice

| Function | File | Requirements |
|---|---|---|
| `CrcDesignerPanel.BINDINGS` | `s19_app/tui/crc_designer_view.py` | R-TB4.15 |
| `CrcDesignerPanel.compose` | `s19_app/tui/crc_designer_view.py` | R-TB4.13, R-TB4.14 |
| `CrcDesignerPanel._text_row` | `s19_app/tui/crc_designer_view.py` | R-TB4.13 |
| `CrcDesignerPanel._select_row` | `s19_app/tui/crc_designer_view.py` | R-TB4.13 |
| `CrcDesignerPanel._sync_reflection_badges` | `s19_app/tui/crc_designer_view.py` | R-TB4.14 |
| `CrcDesignerPanel._is_dirty_from_baseline` | `s19_app/tui/crc_designer_view.py` | R-TB4.14 |
| `CrcDesignerPanel._is_visible_active` | `s19_app/tui/crc_designer_view.py` | R-TB4.15 |
| `CrcDesignerPanel.check_action` | `s19_app/tui/crc_designer_view.py` | R-TB4.15 |
| `CrcDesignerPanel._step_preset` | `s19_app/tui/crc_designer_view.py` | R-TB4.15 |
| `CrcDesignerPanel.action_save_template` | `s19_app/tui/crc_designer_view.py` | R-TB4.15 |
| `CrcDesignerPanel.action_load_template` | `s19_app/tui/crc_designer_view.py` | R-TB4.15 |
| `CrcDesignerPanel.action_prev_preset` | `s19_app/tui/crc_designer_view.py` | R-TB4.15 |
| `CrcDesignerPanel.action_next_preset` | `s19_app/tui/crc_designer_view.py` | R-TB4.15 |
| `CrcDesignerPanel._apply_algorithm` | `s19_app/tui/crc_designer_view.py` | R-TB4.14 |
| `CrcDesignerPanel.on_switch_changed` | `s19_app/tui/crc_designer_view.py` | R-TB4.14 |
| `CrcDesignerPanel._compute_coverage` | `s19_app/tui/crc_designer_view.py` | R-TB4.16 |
| `CrcDesignerPanel._render_coverage_window` | `s19_app/tui/crc_designer_view.py` | R-TB4.16 |
| `CrcDesignerPanel._recompute` | `s19_app/tui/crc_designer_view.py` | R-TB4.14 |
| `WINDOW_KEYS` | `s19_app/tui/window_help.py` | R-TB4.15 |
| `b4_crc_designer_compact_css` | `s19_app/tui/styles.tcss` | R-TB4.13, R-TB4.14 |
