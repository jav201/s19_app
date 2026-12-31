# Shared interfaces, TUI Design 0.8.0 Batch 4, increment 5

## Cross-module helper (flow_screens.py -> screens.py)

- `s19_app/tui/flow_screens.py::flow_kind_look(kind: str) -> Tuple[str, str, str, str]`:
  - Returns `(glyph, chip_label, role_color, short_desc)` from `_KIND_LOOK` (fallback `("·", kind.upper(), DGRAY, "")`).
  - `s19_app/tui/screens.py:121` already imports `from .flow_screens import BrowseRequested` — zero circular dependency; extends that import to `BrowseRequested, flow_kind_look`.

## Pure pipeline geometry helpers (flow_screens.py)

- `pipeline_text(blocks, card_w, spare=0, resolver=None, selected_index=None, compact=False) -> Text`:
  - Backward-compatible default `compact=False` keeps direct unit tests unchanged.
  - When `compact=True` (terminal height `< 36` rows: `80x24`, `104x30`, `120x30`, `120x34`), each card renders in `6` rows (`7` with `annotation_row=True`):
    1. Top border with `#N`
    2. Glyph + role label in role color
    3. Primary label row: `in · file` (Source), `in · doc` (Patch/Check), `in · tpl` (CRC), `in · image` (Write-Out), `A <val_a> · in · B` (A2B, with `val_a` in `LBLUE` ONLY when `image_a.source == A2B_INPUT_FLOW`), `<mode> · human` (ExternalStep), `in · feeds` (Report)
    4. Primary value row: isolated `VALUE` span (or `LBLUE` ONLY when `isinstance(block, A2BBlock)` and `image_b.source == A2B_INPUT_FLOW`) — never regex/prefix matching untrusted filenames!
    5. Optional `annotation_row` (`↳ <src>:` dim or `missing:` `bold RED`), truncated to `inner` via `cell_len`
    6. Compact output row on `out_row = height - 2`: `out · <value>` (`_S_DIM` + `_S_OUT`) where `───▶` cable aligns cleanly
    7. Bottom border
  - `row_text()` enforces exact `card_w` width using Rich `cell_len` truncation and padding, using only `_FLOW_STRUCTURE` glyphs (`╭╮╰╯│←…·—→↳` + ASCII) so `TC-B97-33` stays clean.
- `pipeline_card_x_span(index: int, count: int, card_w: int, spare: int = 0) -> Optional[Tuple[int, int]]`:
  - Pure companion to `pipeline_card_index_at`: returns `(start_x, end_x)` of 0-based card `index`, or `None` when out of bounds.

## Narrow KindChip & CSS isolation rules

- `KindChip.set_narrow(narrow: bool)` + `KindChip.get_content_width(...)`:
  - Textual's `Button` hardcodes `line-pad: 1` (`+ 2` cells) and rejects `line-pad: 0` in TCSS (`StylesheetParseError`).
  - `set_narrow(True)` sets `self._narrow = True` and `self.styles.line_pad = 0`, and `get_content_width` returns `cell_len(self.label.plain)` when `self._narrow`. All 8 full chip labels (`64` cells + `7` 1-cell gaps = `71 <= 75 <= 77`) fit on 1 row at `80x24` with `max_scroll_x == 0` and `"REPORT"` fully painted.
- CSS isolation guard (`_stray_flow_selectors` in `tests/test_batch_c_focus_and_css.py`, `tests/test_b97_flow_builder.py`, `tests/test_batch_e_inc1_flow_usability.py`):
  - Every Flow Builder rule MUST start with `#flow_panel` (e.g., `#flow_panel.flow-compact-h #flow_palette`, `#flow_panel.flow-narrow-w #flow_palette .kind-chip`, `#flow_panel #flow_pipeline_scroll:focus-within`).
  - Every `FlowBlockEditScreen` Report reflow rule targeting `#flow_edit_rpt_*` MUST start directly with `#flow_edit_rpt_zones.rpt-modal-narrow` (NEVER `#block_edit_dialog ... #flow_edit_rpt_*`), while dialog/title/button rules start with `#block_edit_dialog.report-f2-dialog.rpt-modal-narrow` and contain ZERO `#flow_*` IDs! Both `#block_edit_dialog` and `#flow_edit_rpt_zones` receive `.rpt-modal-narrow` when terminal width `< 112` cols.

## Measured 6-size geometry table (`s19env`)

| Terminal size | `#flow_panel` size | `compact_cards` (`app_h < 36`) | `compact_h` (`app_h < 28`) | `narrow_w` (`app_w < 100`) | `rpt_narrow` (`app_w < 112`) |
|---|---|---|---|---|---|
| `80x24` | `79x20` | True (6-7 row cards) | True (`margin-top: 0`) | True (`line_pad=0`, 71/77c) | True (16/17 row stack) |
| `104x30` | `103x26` | True (6-7 row cards) | False (keeps air rows) | False (80/101c) | True (presets unclipped) |
| `120x30` | `119x26` | True (6-7 row cards) | False | False | False (3-zone desktop) |
| `120x34` | `119x30` | True (6-7 row cards) | False | False | False (3-zone desktop) |
| `118x54` | `117x50` | False (full cards) | False (keeps `k=3` air) | False | False (3-zone desktop) |
| `200x44` | `199x40` | False (full cards) | False | False (`#flow_ref <= 64`) | False (3-zone desktop) |
| `220x60` | `219x56` | False (full cards) | False (keeps `k=3` air) | False | False (3-zone desktop) |

## Standing test contract audit (ALL preserved, 0 weakened guards)

- `tests/test_flow_builder_render.py::test_at088b` (`80x24`): compact Check card preserves `in · doc` row + isolated `VALUE` span on `doc_row + 1` -> passes UNMODIFIED.
- `tests/test_tui_flow_builder_b94.py::test_at_b94_15`, `test_tc_b94_20`, `test_at_b94_18` (`120x30`): compact cards preserve `"in · "`, `"in · B"` + isolated `VALUE` span on `b_row + 1`, and `"out"` -> pass UNMODIFIED.
- `tests/test_flow_external_step_b96.py::test_tc1804` (`120x30`): compact EXT-STEP card preserves `f"{block.mode} · human"` on row 3 -> passes UNMODIFIED.
- `tests/test_flow_crc_ui.py::test_tc356`: preserves `in · tpl` and `crc.json` -> passes UNMODIFIED.
- `tests/test_b97_flow_builder.py`:
  - `OUR_COLOURS` (lines 855-859): add symbol `insight_style.RED` (`#fd8383`, 39.3 deg from `WAITING_HUMAN`, distinct from Rich `[red]` `#800000`) alongside existing `CYAN`, `LBLUE`, `PATCH_TEAL`. Named reconciliation in `inc-5/03-rulings.md`.
  - `test_tc_b97_18`: `CRC_FAMILY` (`23.0°` from `WAITING_HUMAN`), `CYAN` (`160.1°`), `LBLUE` (`176.6°`), `RED` (`39.3°`) all >= 20 deg from `WAITING_HUMAN`.
  - `test_tc_b97_51`: `#flow_pipeline` (`can_focus=True`) precedes `KIND_CHIPS`; `KEY_GROUPS` order and `#flow_pipeline_scroll` right-scroll stay intact.
- `tests/test_b97_width.py`: `118x54`/`220x60` have `app_h >= 36` -> `compact_cards=False`, `compact_h=False`, full cards & `k = 3` separators untouched; `#flow_ext_instruction`/`#flow_ext_output` stay uncapped (`#flow_ref` only gets `max-width: 64`).
- `tests/test_b102_flow_block_edit.py`: title uses `safe_text(self._block.kind).plain.upper()` (`source`, `write_out`, `external_step`) so `TC-B102-FB-01` passes, and `style=role_color` (NO `"bold"` span) so `TC-B102-FB-06` `MARKUP_SPAN_RE` passes.
- `tests/test_batch_e_inc1_flow_usability.py`: `test_r_be_1a` (`"Sprint"` painted at `80x24`), `test_r_be_3c` (`"2/3"` painted at `80x24` + `max_scroll_x==0` at `120x30`), `test_r_be_4a` (`scroll_visible=False` preserves scrolled click on card 5), `test_r_be_4b` (`"REPORT"` painted at `80x24` + `height==1` at `118x54`) ALL pass UNMODIFIED.
- `tests/test_batch_c_focus_and_css.py`: `_stray_flow_selectors` passes because every `#flow_*` CSS selector is properly rooted!
