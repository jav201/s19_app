# Shared Interfaces — Variant F Increment 1 (Post-E3 Reconciled)

## `s19_app/tui/patch_four_base.py`

### `_matrix_scrub(text: str, *, max_cells: int = 128) -> str`
- **Purity:** Presentation-pure (C-7); stdlib + `rich.cells.cell_len` + `definition_sheet.plain` only.
- **Order of operations (R-PF1-009):**
  1. Strip ANSI OSC (`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`) and ANSI CSI (`\x1b\[[0-?]*[ -/]*[@-~]`) and remaining 2-byte ESC sequences (`\x1b[@-Z\\-_]`).
  2. Remove `\r`, `\n`, C0/C1 controls (`[\x00-\x1f\x7f-\x9f]`), Unicode line/paragraph separators (`\u2028`, `\u2029`), Unicode bidi controls (`\u061c`, `\u200e`, `\u200f`, `\u202a-\u202e`, `\u2066-\u2069`), and zero-width/BOM characters (`\u200b-\u200d`, `\ufeff`).
  3. Bound by terminal cell width `<= max_cells` (128 default) via cell-aware truncation without ellipsis (`overflow="crop"`).

### `render_diff_matrix(pair: FourBasePair, pane_width: int, *, base_error: Optional[str] = None, error_base: Optional[str] = None, hex_label: str = "Hex", phys_label: str = "Phys") -> Text`
- **Purity:** Presentation-pure (C-7); `rich.text.Text` + `insight_style` tokens (`CYAN`, `DGRAY`, `PURPLE`, `RED`, `VALUE`) only; `Text.append` only (never `Text.from_markup`).
- **Inputs:**
  - `pair: FourBasePair` — immutable before/after four-base snapshot (`ORIGINAL` for physical row is ALWAYS `pair.phys_before`, never a composite `a → b` string for bench `d`/`p`).
  - `pane_width: int` — available content width in cells (`>= 1`, always read from `#v2_right_pane.content_size.width` on every paint and resize).
  - `base_error: Optional[str]` — active secondary-base decode refusal text, if any (scrubbed via `_matrix_scrub`).
  - `error_base: Optional[str]` — base key (`"dec"`, `"hex"`, `"utf"`, or `"phys"`) that triggered `base_error`.
  - `hex_label: str` — `"Hex"`, `"Hex LE"`, or `"Hex BE"` (scrubbed via `_matrix_scrub`).
  - `phys_label: str` — `"Phys"`, `"+Δ op"`, or `"×% op"` (scrubbed via `_matrix_scrub`).
- **Marker table (per row, evaluated independently):**
  1. Missing image (`orig in ("--", "-")` and `after in ("--", "-")` and not refused): marker `·` (`DGRAY`), pending omitted (`""`).
  2. Refused row (`(key == "phys" and pair.is_refused)` or `(base_error is not None and error_base == key)` or `(base_error is not None and error_base is None and key == "phys")`): marker `→` (`RED`), pending value + ` ✗` (`RED`).
  3. Changed row (`orig != after`): marker `→` (`PURPLE`), pending value (`PURPLE`).
  4. Unchanged row (`orig == after`): marker `=` (`DGRAY`), wide shows `after` (`DGRAY`), compact shows `=` cleanly without repeating long unchanged strings.
- **Alignment & overflow rule:**
  - Every column width is computed using `rich.cells.cell_len` (never `len()` / `str.ljust()`).
  - Wide mode (`pane_width >= 44`): label column `8` cells (`BASE    ORIGINAL (IMAGE)    PENDING`), `orig_col = max(16, min(max_orig_cells, pane_width - 20))`.
  - Compact mode (`pane_width < 44`): label column `7` cells (`BASE   ORIGINAL  NEW`), giving at least 1 trailing space after 6-cell `"Hex LE"` / `"Hex BE"`.
  - Every complete `ORIGINAL` value (up to 48 cells scalar / 128 cells hostile bound) is rendered with ZERO ellipsis truncation: if `lbl_w + cell_len(orig) + 3 + cell_len(pend) <= pane_width`, render on 1 line; otherwise render `LABEL + ORIGINAL` on line 1 and indented `(" " * lbl_w) + marker + pending` on line 2 (`header + >= 4 base rows`, 1–2 lines per row).

### `fit_v2_widths(view_width: int) -> SheetWidths`
- **Wide (`view_width >= 48`):** Unchanged 6-column allocation (`Parameter`, `Kind`, `Current`, `New`, `Unit`, `Limits`).
- **Narrow (`view_width < 48`, clamped at `max(30, view_width)`):** Drops `Kind` (`kind=0`) and `Limits` (`limits=0`); overhead = `mark(2) + 4 gutters = 6` cells; `avail = max(24, view_width - 6)`; `w_unit = 4 if avail < 32 else 5`; `rem = avail - w_unit`; `w_name = max(8, int(rem * 0.40))`; `w_cur = max(6, int(rem * 0.30))`; `w_new = max(6, rem - w_name - w_cur)`.
- `_v2_columns(widths)` returns only columns with `width > 0`.
- `v2_row_line(...)` emits ONLY columns in `_v2_columns(widths)` and skips zero-width `Kind` / `Limits` cell construction (`adaptive_limits_cell` / `compact_range_cell` skipped when `widths.limits <= 0`), guaranteeing `v2_header_line(w).cell_len == v2_header_rule(w).cell_len == v2_row_line(...).cell_len <= max(30, view_width)` for both scalar and `ArrayBenchSheet` rows (narrow bench rows drop `Kind`/`Limits` columns cleanly because the selected row detail line carries the shape and bounds).

## `s19_app/tui/screens_directionb/patch_editor/sheet.py`

### `StagingSheet` DOM, CSS & inc-2 Handoff Contract
- Mounts `Static("", id="v2_diff_matrix", markup=False)` inside `#v2_right_pane` directly after `#v2_delta` and before the first `.v2-field-row`.
- Initializes all four `.v2-was` widgets (`#v2_was_phys`, `#v2_was_dec`, `#v2_was_hex`, `#v2_was_utf`) with `display = False` in `compose()` and keeps `w.display = False` in `_paint_v2_pane()` while still updating their render text (superseding `R-PE-V2.22`'s visible inline side-stub layout per operator `Decision: F`).
- `#patch_sheet_input` created with `compact=True`.
- `StagingSheet > #v2_left_col { width: 1fr; height: 1fr; }` (automatically fills remaining width at `200x44` when `#v2_right_pane` caps at `max-width: 68`, and expands to `100%` when `inc-2`'s Right Drawer sets `#v2_right_pane { display: none; }` without overriding `#v2_left_col` width!).
- `StagingSheet > #v2_right_pane { width: 46%; max-width: 68; height: 1fr; padding: 0 1; scrollbar-size-vertical: 1; scrollbar-size-horizontal: 0; }` (`inc-2` drawer must NOT set an explicit width on `#v2_right_pane`; toggling the drawer repaints via `on_resize`).
- `#v2_mem { margin-bottom: 1; }` reserves bottom scroll clearance so docked `#v2_btns` (`dock: bottom; height: 1; background: $bg-panel;`) never occludes the last `#v2_mem` row at max scroll.
- `StagingSheet.on_resize` calls `self._paint()` so resizing the terminal or toggling `inc-2`'s drawer immediately recalculates `#v2_diff_matrix`, compact header, and button labels.
- Compact height trigger uses `self.is_attached and self.app.size.height < 30`: renders `#v2_hdr` on 1 line (`target · 0xADDR · type_tag`) and sets `-compact-matrix` on `#v2_diff_matrix` (`border-top: none; border-bottom: none; padding: 0;`).
- Tracks `self._v2_base_error_base: Optional[str]` on secondary-base decode errors and passes `error_base=self._v2_base_error_base` into `render_diff_matrix`.
- `StagingSheet._sync_action_buttons(self, pane_w: int, pair: FourBasePair, row: SheetRow) -> None` delegates Revert/Discard/Unstage naming to `self._sync_revert_button_label(row)`, accounts for the 1-cell vertical scrollbar, and adapts Stage and Snap labels (`plain(pair.snap_candidate)` wrapped in `Text(...)`) so zero buttons clip right.
