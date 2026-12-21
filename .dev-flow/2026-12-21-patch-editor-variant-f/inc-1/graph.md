# Patch Editor Variant F — Increment 1 Code-Wire Graph

## Nodes

_matrix_scrub
req: R-PF1-009
in: str text, int max_cells
out: str cleaned
func: strips ANSI CSI/OSC/ESC sequences, C0/C1 controls, CR/LF, Unicode bidi overrides/isolates, line/paragraph separators, and zero-width/BOM characters before cell-bounding to at most max_cells
examples: (T-3a) `\x1b[31mBAD\x00\u202e\u2028` with max_cells `128` -> `"BAD"` with zero ESC/CSI/bidi/control residues; (T-3b) `"\x1b]0;title\x07" + "A" * 200` with max_cells `128` -> `"A" * 128` with cell_len `128`
module: s19_app/tui/patch_four_base.py

render_diff_matrix
req: R-PF1-001, R-PF1-002, R-PF1-003, R-PF1-004, R-PF1-009
in: FourBasePair pair, int pane_width, Optional[str] base_error, Optional[str] error_base, str hex_label, str phys_label
out: Text matrix
func: builds a cell_len-aligned four-base INCA comparison matrix (wide >=44c with 8-cell labels or compact <44c with 7-cell labels) using pair.phys_before as physical original, distinct missing/refused/changed/unchanged markers, continuation line on overflow without ellipsis, and full hostile scrub
examples: (T-1) pair with phys `2048.00`->`10.25` is_refused True, dec `4096 (0x1000)`->`16 (0x0010)`, hex `00 10`->`10 00`, utf `"··" (\x00\x10)` unchanged, pane_width `52`, hex_label `"Hex LE"` -> wide header `BASE    ORIGINAL (IMAGE)    PENDING`, `→` + `✗` on Phys, `→` on Dec/Hex, `=` on UTF-8, all 4 originals complete; (T-2) same pair, pane_width `35`, hex_label `"Hex LE"` -> compact header `BASE   ORIGINAL  NEW`, space after `Hex LE`, all 4 originals complete with zero ellipsis and continuation line if wider than 35; (T-3c) bench d pair `1.0`->`3.0` with phys_label `"+Δ op"` -> ORIGINAL is `1.0` (single `→` on row); missing-image pair `--`/`--` -> `·` marker; secondary base_error on `error_base="hex"` -> `✗` on Hex row; CJK value `"日本語"` aligned by `cell_len`
module: s19_app/tui/patch_four_base.py

fit_v2_widths
req: R-PF1-008
in: int view_width
out: SheetWidths widths
func: computes zero-overflow left-pane column widths keeping all 6 columns when view_width >= 48 and dropping Kind and Limits (kind=0, limits=0) with 6-cell overhead for view_width < 48 (clamped at 30)
examples: (T-4) view_width `30` -> kind `0`, limits `0`, header cell_len == `30`; view_width `40` -> kind `0`, limits `0`, header cell_len == `40`; (T-5) view_width `48` and `80` -> all 6 columns > `0`, header cell_len <= `view_width`
module: s19_app/tui/patch_four_base.py

_v2_columns
req: R-PF1-008
in: SheetWidths widths
out: tuple[tuple[str, int], ...] columns
func: returns only the positive-width columns from widths in canonical order so header, rule, and row loops share one column list
examples: (T-6) SheetWidths(2, 11, 0, 8, 10, 5, 0, 0) -> 4 columns (`Parameter`, `Current`, `New`, `Unit`) summing with mark+gutters to `40`
module: s19_app/tui/patch_four_base.py

v2_row_line
req: R-PF1-008
in: SheetRow row, SheetWidths widths, bool selected, Optional[str] pending, Optional[Preview] preview, object state, bool odd
out: Text line
func: renders one scalar or bench parameter row emitting only positive-width columns from _v2_columns and skipping zero-width Kind/Limits cell formatting so row cell_len equals header and rule cell_len
examples: (T-7) scalar and bench rows with fit_v2_widths(30) and fit_v2_widths(40) -> line.cell_len == v2_header_line(widths).cell_len == v2_header_rule(widths).cell_len <= view_width
module: s19_app/tui/patch_four_base.py

StagingSheet.compose
req: R-PF1-005, R-PF1-006
in: StagingSheet self
out: ComposeResult widgets
func: composes StagingSheet with `1fr` left column, 46%-width right pane capped at 68 cells with 1-cell scrollbar, compact `#patch_sheet_input`, `#v2_diff_matrix` mounted above the four `.v2-field-row` inputs, hidden `.v2-was` stubs initialized with display False, bottom clearance on `#v2_mem`, and bottom-docked `#v2_btns`
examples: (T-8) mounted StagingSheet -> `#v2_diff_matrix` precedes `#patch_sheet_input`, `#patch_sheet_input.compact` is True, every `.v2-was` has display False, `#v2_btns` has `dock: bottom`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet.on_resize
req: R-PF1-006, R-PF1-007
in: StagingSheet self, events.Resize event
out: None
func: repaints the sheet and right pane on resize so matrix width mode, 1-line compact header, and button sizing stay synchronized with container dimensions
examples: (T-9a) resizing from 80x24 to 120x34 switches `#v2_diff_matrix` from compact to wide header and clears `-compact-matrix`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._paint_v2_pane
req: R-PF1-001, R-PF1-004, R-PF1-005, R-PF1-006, R-PF1-007
in: StagingSheet self, SheetRow row, Optional[Preview] preview, object state
out: None
func: reads live pane_w and attached app height, renders 1-line `#v2_hdr` and toggles `-compact-matrix` when app height < 30, updates `#v2_diff_matrix` via render_diff_matrix with error_base, keeps `.v2-was` text updated with display False, and calls `_sync_action_buttons`
examples: (T-9b) 80x24 viewport with CAL_RPM_LIM refused `10.25` -> `#v2_hdr` is 1 line, `#v2_diff_matrix` has `-compact-matrix`, all 4 original values visible without ellipsis, `.v2-was` display False
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._sync_action_buttons
req: R-PF1-006
in: StagingSheet self, int pane_w, FourBasePair pair, SheetRow row
out: None
func: delegates Revert/Discard/Unstage naming to `_sync_revert_button_label(row)`, accounts for vertical scrollbar width, and adapts `#v2_btns` narrow class, Stage label, and Snap label (`plain(pair.snap_candidate)`) so every visible button fits inside `#v2_right_pane.content_region` across 80x24..200x44
examples: (T-10) pane_w `33` with Snap candidate `10.0` -> Stage, Discard/Unstage, and Snap all fit within `33` cells with zero right clip; (T-11) pane_w `56` -> Stage shows `Stage (Alt+S)`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
