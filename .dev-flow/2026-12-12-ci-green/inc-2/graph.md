# CI-green inc-2 graph (Patch Editor sheet and bench)

Groups: G1 owns patch_four_base.py, sheet.py and bench_sheet.py; G2 owns styles.tcss and window_help.py. The one interface between them is none: G2 edits text only. Inside G1, delta_lines is the pure contract the pane paint calls.

## Nodes

delta_lines
req: R-PE-DEF.26, R-PE-DEF.27, R-PE-DEF.28.2, R-PE-DEF.77, R-PE-DEF.98, R-PE-DEF.99, R-PE-DEF.100, R-PE-DEF.118, R-PE-DEF.119, R-PE-DEF.121, R-PE-DEF.122, R-PE-BENCH.16.1, R-PE-BENCH.16.2, R-PE-BENCH.16.3, R-PE-BENCH.16.4, R-PE-BENCH.16.5, R-PE-BENCH.16.6, R-PE-BENCH.16.7, R-PE-BENCH.16.8
in: SheetRow row; str? pending; Preview? preview; BenchState? state
out: list[Text] lines
func: new, pure (no textual import); the Delta lines of the selected row for the right pane, each styled: a number, bit-mask, enum or text row gives one line (its Delta line, `✗ refused`, a NaN or not-finite or no-current-value line, or the nothing-new line); a bench row whose values are decoded gives its cursor-cell line, then the summary line or `✗ refused` while it is pending or staged; a fallback row or a bench row not yet decoded gives no line. Style: bold PURPLE while pending, bold GREEN while staged and not pending, bold RED for a refused preview, dim for a clean row. Reuses the short number, signed and general writers of the definition sheet and the changed-cell and max-delta helpers of the definition bench
examples: (T-1) number row current `10`, limits -40 and 150, decimals `1`, pending "25.5", preview decode `25.5` -> lines [`Δ +15.5 (+8.2% of range)`] in bold PURPLE
examples: (T-2) the same row staged at 25.5 and not pending -> lines [`Δ +15.5 (+8.2% of range)`] in bold GREEN
examples: (T-3) bit-mask row stored `12`, staged stored `200` -> lines [`Δ +188`]; enum row stored `1`, preview stored `3` -> lines [`Δ 1 → 3`]; text row of span `8`, current "ABC", preview "ABD" -> lines [`Δ 1 chars`]
examples: (T-4) number row pending "abc", preview result a Refusal -> lines [`✗ refused`] in bold RED
examples: (T-5) number row neither staged nor pending -> lines [`Δ — nothing new on this row`] dim
examples: (T-6) number row current `10`, new `12`, no limits -> lines [`Δ +2`]; limits 5 and 5 -> lines [`Δ +2`]
examples: (T-7) FLOAT32 row of erased flash, current NaN, staged `25.5` -> lines [`Δ n/a — current is NaN`] in bold GREEN
examples: (T-8) number row current inf, new `1` -> lines [`Δ n/a — not finite`]; current `1`, new inf -> lines [`Δ n/a — not finite`]
examples: (T-9) staged number row whose span the image does not hold (current text `--`) -> lines [`Δ n/a — no current value`]
examples: (T-10) staged row with the fallback operations (kind `none`) -> lines `[]`
examples: (T-11) curve, values decoded, point 2 current `24691`, cursor (2, 0), edit {(2,): "1200"} -> lines [`Δ cell [2] 24.7k → 1.20k  -23491`, `max |Δ| 23.5k · 1 pending`] in bold PURPLE
examples: (T-12) curve staged with point 0 moved from `24691` to `1200`, no edit, cursor (0, 0) -> lines [`Δ cell [0] 24.7k → 1.20k  -23491`, `max |Δ| 23.5k · 1 staged`] in bold GREEN; cursor (1, 0) on an unchanged point -> lines [`Δ cell [1] unchanged`, `max |Δ| 23.5k · 1 staged`]
examples: (T-13) clean curve, cursor (2, 0) -> lines [`Δ cell [2] unchanged`]
examples: (T-14) curve point 0 current NaN, edit {(0,): "5"} -> lines [`Δ cell [0] n/a — current is NaN`, `max |Δ| n/a · 1 pending`]
examples: (T-15) map, cursor (1, 2) on a cell whose current value is inf, edit of that cell "5" -> lines [`Δ cell [x1,y2] n/a — not finite`, `max |Δ| n/a · 1 pending`]
examples: (T-16) curve with edit {(2,): "1200"} and a refused preview -> lines [`Δ cell [2] 24.7k → 1.20k  -23491`, `✗ refused`], the second in bold RED
examples: (T-17) curve whose values are still decoding (values None) -> lines `[]`
module: s19_app/tui/patch_four_base.py

adaptive_limits_cell
req: R-PE-DEF.104, R-PE-DEF.105, R-PE-DEF.114
in: SheetRow row; object value; int width; str tone = ""
out: Text cell
func: the Limits cell at the given width; slot 4, 5 or 6 cells by width and a track of width minus two slots minus 2; changed so that a current or new value that is not finite, or a position that is not finite, draws the no-position track with `?` on cell floor((t - 1) / 2) and no mark, where it now leaves the mark out and draws the plain track; the compact form below 15 cells and for unusable limits is unchanged
examples: (T-18) width `18`, limits -40 and 150, current NaN, value None -> cell ` -40 ├──?───┤  150`; current NaN, value `25.5` -> the same cell; current `10`, value inf -> the same cell
examples: (T-19) width `15`, limits -40 and 150, current NaN -> cell ` -40 ├─?─┤  150`; width `19` -> cell ` -40 ├───?───┤  150`
examples: (T-20) width `8`, limits -40 and 150, current NaN -> cell `-40…150 ` (compact form, no `?`)
examples: (T-21) width `19`, limits -40 and 150, current `10`, value `25.5` -> cell ` -40 ├──●◆───┤  150` (unchanged); width `36` -> slots of 6 cells and a track of 22 cells
examples: (T-22) width `18`, limits 0 and 65535, current `100`, value None -> cell `   0 ├●─────┤  7e4`
module: s19_app/tui/patch_four_base.py

four_base_for_row
req: R-PE-BENCH.114
in: SheetRow row; Preview? preview; BenchState? state = None
out: FourBasePair pair
func: the 4-base snapshot of the row; changed in its bench branch so that a row with no bench edit whose staged overlay differs from the image (row.is_staged) gets the verdict `● staged in patch script` in GREEN instead of `✓ matches image`
examples: (T-23) curve row with is_staged True, state edit {}, values decoded -> pair.verdict_text `● staged in patch script`
examples: (T-24) clean curve row, is_staged False, state edit {} -> pair.verdict_text `✓ matches image`
module: s19_app/tui/patch_four_base.py

fit_v2_widths
req: R-PE-DEF.89
in: int view_width
out: SheetWidths widths
func: unchanged; the fitted grid widths of the Definitions, with a Delta width of 0; the row is G = view_width wide for every view_width of 48 or more
examples: (T-25) view_width `50` -> widths (2, 10, 5, 7, 7, 5, 8, 0); `77` -> (2, 15, 6, 12, 12, 6, 18, 0); `145` -> (2, 35, 6, 27, 27, 6, 36, 0)
module: s19_app/tui/patch_four_base.py

v2_row_line
req: R-PE-DEF.28.1, R-PE-DEF.98, R-PE-DEF.99, R-PE-DEF.100, R-PE-BENCH.17
in: SheetRow row; SheetWidths widths; bool selected; str? pending; Preview? preview; object state = None; bool odd = False
out: Text line
func: unchanged; one sheet row: mark, Parameter, Kind, Current, New, Unit, Limits, each followed by its gutter; New and the mark take the row's tone; a bench row's Limits is the bench range or no-limits form
examples: (T-26) clean number row, widths of view_width 50 -> New cell `·` padded to 7 cells, mark `  `
examples: (T-27) staged number row -> mark `●` and New cell in bold GREEN; pending row -> mark `◆` and New cell in bold PURPLE; pending row with a refused preview -> New cell in bold RED
examples: (T-28) curve row with limits 0 and 65535, Limits width 18 -> Limits cell `0 … 65.5k` then 9 spaces; curve row with no limits -> Limits cell `-` then 17 spaces
module: s19_app/tui/patch_four_base.py

StagingSheet.compose
req: R-PE-DEF.93, R-PE-DEF.120, R-HYG.3
in: none
out: ComposeResult widgets
func: the left column (the grid container with horizontal overflow hidden, the hidden bar) and the right pane; changed to add one markup-free Delta Static between the target identity and the Phys row; the Dec, Hex and UTF-8 base inputs stay OS-clipboard inputs
examples: (T-29) mount at 80x24, 118x54 and 220x60 -> the grid shows no horizontal scrollbar at each size, the header line is at most `50`, `77` and `145` cells
examples: (T-30) mount -> right-pane children in order: identity, Delta Static, Phys row, its was line, Dec row, Hex row, UTF-8 row, verdict, memory, buttons
examples: (T-31) the repository text-box census after the change -> `69` OS-clipboard single-line boxes and `0` stock inputs
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._paint_v2_pane
req: R-PE-DEF.120, R-PE-BENCH.114
in: SheetRow? row; Preview? preview
out: None
func: paints the right pane; changed to write the lines of delta_lines for the selected row (with its pending text and bench state) into the Delta Static, joined by newlines, and to clear it when no row is selected
examples: (T-32) 120x34, DISPLAY_0001 selected (current NaN, staged 25.5) -> pane lines start with `DISPLAY_0001`, the address line, then `Δ n/a — current is NaN`, then the Phys row
examples: (T-33) 120x34, CURVE_DEF_0002 selected with point 2 edited to 1200 -> after the identity lines `Δ cell [2] 24.7k → 1.20k  -23491` then `max |Δ| 23.5k · 1 pending`, then the Phys row
examples: (T-34) a staged curve selected with no bench edit -> the verdict line starts `● staged in patch script`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

ArrayBenchSheet._paint
req: R-PE-BENCH.11
in: none
out: None
func: rebuilds each decoded bench row's summary strip for the Current width of this paint before the sheet repaints; changed to compare each strip's cell length with the strip width of the painted Current width (Current width minus the count's digits minus 2) instead of a per-name cache that a later decode result can leave stale
examples: (T-35) 100-element 1-D array (16 grid columns) summarised at view width 145, then resized to 50 -> Current cell is a strip of `2` blocks then ` 100`; resized to 77 -> a strip of `6` blocks then ` 100`; back to 145 -> a strip of `16` blocks then ` 100`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._derive
req: R-PE-BENCH.11
in: Definition definition; object decoded; BenchValues values
out: dict derived
func: derives axes, lo, hi, labels and the summary strip of a finished decode; changed to build the strip for the Current width of the grid as last painted, never a width read before the first layout
examples: (T-36) a summary decode that started before the first layout (fallback width 111, Current 20) and ends after a paint at view width 50 (Current 7) -> derived strip of `2` cells for a 100-element array
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

sheet_body_focus_rule
req: R-PE.113
in: none
out: str rule
func: the focus-tint rule of the scrolling bodies; changed so its sheet-body selector is rooted at the Patch Editor panel; the other selectors and declarations stay byte-equal
examples: (T-37) the selector list of the focus-tint rule -> holds `#patch_editor_panel #patch_sheet_body:focus` and no bare `#patch_sheet_body:focus`; the stylesheet's unscoped Patch selectors outside the 4 allowed shared class rules -> `0`
module: s19_app/tui/styles.tcss

landing_pane_height_rules
req: R-PE-DEF.1.1
in: none
out: str rules
func: unchanged; the landing pane is 6 rows while the Patch script tab is shown and 13 rows with the class of another tab
examples: (T-38) Patch script tab at 80x24, 118x54 and 220x60 -> landing pane height `6` at each size
module: s19_app/tui/styles.tcss

patch_help_steps
req: R-PE-DEF.85
in: none
out: list[str] steps
func: the steps of the Patch Editor help section; changed to drop the Home and End clause from the STAGING SHEET step
examples: (T-39) the STAGING SHEET step -> "STAGING SHEET — ↑↓ select a row, enter moves to the formula input, ←→ choose an enum entry, esc returns from the formula input to the sheet." with no `home` and no `end`
module: s19_app/tui/window_help.py
