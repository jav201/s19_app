# Patch Editor Variant F — Increment 1 Code-Wire Graph

## Nodes

render_diff_matrix
req: R-PF1-001, R-PF1-002, R-PF1-003, R-PF1-004, R-PF1-009
in: FourBasePair pair, int pane_width, Optional[str] base_error, str hex_label, str phys_label
out: Text matrix
func: builds an aligned 5-line four-base INCA comparison matrix (wide >=44c or compact <44c) with complete original values, change/refusal markers, and control-char/128-char hostile bounds
examples: (T-1) pair with phys `2048.00`->`10.25` refused, dec `4096 (0x1000)`->`16 (0x0010)`, hex `00 10`->`10 00`, utf `"··" (\x00\x10)` unchanged, pane_width `52` -> wide header `BASE    ORIGINAL (IMAGE)    PENDING`, `→`, `✗`, `=`, all 4 original values intact; (T-2) same pair, pane_width `35` -> compact header `BASE  ORIGINAL  NEW`, all 4 original values intact with zero ellipsis; (T-3) pair containing `\x1b[31mBAD\x00` and 200-char string -> ESC/NUL stripped and value length <= 128
module: s19_app/tui/patch_four_base.py

fit_v2_widths
req: R-PF1-008
in: int view_width
out: SheetWidths widths
func: computes zero-overflow left-pane column widths keeping all 6 columns when view_width >= 48 and dropping Kind and Limits (kind=0, limits=0) below 48 cells
examples: (T-4) view_width `40` -> kind `0`, limits `0`, header cell_len <= `40`; (T-5) view_width `80` -> all 6 columns > `0`, header cell_len <= `80`
module: s19_app/tui/patch_four_base.py

_v2_columns
req: R-PF1-008
in: SheetWidths widths
out: tuple[tuple[str, int], ...] columns
func: returns only the positive-width columns from widths in canonical order
examples: (T-6) SheetWidths(2, 14, 0, 10, 10, 4, 0, 0) -> 4 columns (`Parameter`, `Current`, `New`, `Unit`)
module: s19_app/tui/patch_four_base.py

v2_row_line
req: R-PF1-008
in: SheetRow row, SheetWidths widths, bool selected, Optional[str] pending, Optional[Preview] preview, object state, bool odd
out: Text line
func: renders one parameter row emitting only columns whose width is greater than zero so row width equals header width
examples: (T-7) narrow widths from fit_v2_widths(40) -> line.cell_len == v2_header_line(widths).cell_len <= `40`
module: s19_app/tui/patch_four_base.py

StagingSheet.compose
req: R-PF1-005, R-PF1-006
in: StagingSheet self
out: ComposeResult widgets
func: composes StagingSheet with compact `#patch_sheet_input`, `#v2_diff_matrix` mounted above the four `.v2-field-row` inputs, hidden `.v2-was` stubs, 46%-width right pane capped at 68 cells with 1-cell scrollbar, and bottom-docked `#v2_btns`
examples: (T-8) mounted StagingSheet -> `#v2_diff_matrix` precedes `#patch_sheet_input`, `#patch_sheet_input.compact` is True, `#v2_btns` has `dock: bottom`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._paint_right_pane
req: R-PF1-001, R-PF1-004, R-PF1-005, R-PF1-006, R-PF1-007
in: StagingSheet self, SheetRow row, Optional[Preview] preview, object state
out: None
func: updates 1-line compact header when viewport height < 30, renders `#v2_diff_matrix` via render_diff_matrix, keeps `.v2-was` display False while updating render text, and delegates button sizing to `_sync_action_buttons`
examples: (T-9) 80x24 viewport with CAL_RPM_LIM refused `10.25` -> `#v2_hdr` is 1 line, `#v2_diff_matrix` has `-compact-matrix`, all 4 original values visible, `.v2-was` display False
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._sync_action_buttons
req: R-PF1-006
in: StagingSheet self, int pane_w, FourBasePair pair, SheetRow row
out: None
func: adapts `#v2_btns` narrow class, Stage label, Snap label, and Revert/Discard/Unstage label so every visible button stays inside `#v2_right_pane.content_region` across 80x24..200x44
examples: (T-10) pane_w `34` with Snap candidate `10.0` -> Stage, Discard/Unstage, and Snap all fit within `34` cells with zero right clip; (T-11) pane_w `56` -> Stage shows `Stage (Alt+S)`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
