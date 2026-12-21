# Shared Interfaces — Variant F Increment 1

## `s19_app/tui/patch_four_base.py`

### `render_diff_matrix(pair: FourBasePair, pane_width: int, *, base_error: Optional[str] = None, hex_label: str = "Hex", phys_label: str = "Phys") -> Text`
- **Purity:** Presentation-pure (C-7) — standard library + `rich.text.Text` + `insight_style` color tokens only; zero `textual` imports, zero raw `#RRGGBB` hex literals.
- **Inputs:**
  - `pair: FourBasePair` — immutable before/after four-base snapshot.
  - `pane_width: int` — available content width in cells (`>= 1`).
  - `base_error: Optional[str]` — active secondary-base decode refusal text, if any.
  - `hex_label: str` — `"Hex"`, `"Hex LE"`, or `"Hex BE"` matching byte order.
  - `phys_label: str` — `"Phys"`, `"+Δ op"`, or `"×% op"`.
- **Outputs:** Single `rich.text.Text` object with 5 lines (`header` + 4 base rows: `Phys`, `Dec`, `Hex`, `UTF-8`).
- **Invariants:**
  - Wide mode (`pane_width >= 44`): header `BASE    ORIGINAL (IMAGE)    PENDING`; full original column (`orig_col >= 16`) + arrow (`→` when changed or refused, `=` when unchanged) + pending value + `✗` suffix on refused physical row.
  - Compact mode (`pane_width < 44`): header `BASE  ORIGINAL  NEW`; full original value (untruncated up to 48 chars) + compact arrow (`→` / `=`) + compact pending token (`✗` on refused physical row).
  - Hostile input bound: all values scrubbed via `plain(...)` (strips C0/C1 control chars and ANSI ESC sequences) and bounded to `<= 128` characters.

### `fit_v2_widths(view_width: int) -> SheetWidths`
- **Wide (`view_width >= 48`):** Unchanged 6-column allocation (`Parameter`, `Kind`, `Current`, `New`, `Unit`, `Limits`).
- **Narrow (`view_width < 48`):** Drops `Kind` (`kind=0`) and `Limits` (`limits=0`) so 4 columns (`Parameter`, `Current`, `New`, `Unit`) satisfy `v2_header_line(w).cell_len <= max(30, view_width)` with zero wrapping at `80x24`.
- `_v2_columns(widths)` and `v2_row_line(...)` emit only columns with `width > 0`.

## `s19_app/tui/screens_directionb/patch_editor/sheet.py`

### `StagingSheet` right pane DOM & CSS contract
- Mounts `Static("", id="v2_diff_matrix", markup=False)` inside `#v2_right_pane` directly after `#v2_delta` and before the first `.v2-field-row`.
- Keeps `#v2_was_phys`, `#v2_was_dec`, `#v2_was_hex`, `#v2_was_utf` mounted and updated in Python for `.render()` compatibility, with `display = False` (superseded by `#v2_diff_matrix`).
- `#patch_sheet_input` created with `compact=True`.
- `#v2_left_col` (`width: 54%`), `#v2_right_pane` (`width: 46%; max-width: 68; scrollbar-size-vertical: 1; scrollbar-size-horizontal: 0;`).
- `#v2_btns` (`dock: bottom; height: 1;`), responsive labels managed by `StagingSheet._sync_action_buttons(pane_w, pair)`.
- `StagingSheet` CSS class `-compact-matrix` toggled on `#v2_diff_matrix` when viewport height `< 30`.
