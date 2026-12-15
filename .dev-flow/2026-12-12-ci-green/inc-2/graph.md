# CI-green inc-2 graph (Patch Editor sheet and bench)

Groups: G1 owns patch_four_base.py, sheet.py and bench_sheet.py; G2 owns window_help.py and the test-side changes of R-PE.113, R-PE.114 and R-PE-DEF.85. The one interface between them is none: G2 edits text and tests only. inc-2 makes no edit to styles.tcss (E3 F-1, option b): the 4 append-only prefix guards stay byte-equal, and inc-3's graph line 17 assumption still holds. Inside G1, delta_lines is the pure contract the pane paint calls.

## Nodes

delta_lines
req: R-PE-DEF.26, R-PE-DEF.27, R-PE-DEF.28.2, R-PE-DEF.77, R-PE-DEF.98, R-PE-DEF.99, R-PE-DEF.100, R-PE-DEF.118, R-PE-DEF.119, R-PE-DEF.121, R-PE-DEF.122, R-PE-BENCH.16.1, R-PE-BENCH.16.2, R-PE-BENCH.16.3, R-PE-BENCH.16.4, R-PE-BENCH.16.5, R-PE-BENCH.16.6, R-PE-BENCH.16.7, R-PE-BENCH.16.8, R-PE-BENCH.16.9, R-PE-BENCH.16.10
in: SheetRow row; str? pending; Preview? preview; BenchState? state
out: list[Text] lines
func: new, pure (no textual import); the Delta lines of the selected row for the right pane, each styled: a number, bit-mask, enum or text row gives one line (its Delta line, `✗ refused`, a NaN or not-finite or no-current-value line, or the nothing-new line); a bench row whose values are decoded gives its cursor-cell line, then the summary line or `✗ refused` while it is pending or staged; a fallback row or a bench row not yet decoded (values, or staged values of a staged row without an edit) gives no line. One precedence decides the single line, first match wins: refused, nothing new, no current value, current is NaN, not finite (an overflowed delta of a finite pair included), the delta; the bench cursor-cell line takes the same order. Signed delta: general format of at most 6 significant digits, zero of either sign written `+0`; percent only with two finite limits, a positive finite span and a finite result. Cell numbers (cursor line and summary value): 3 significant digits below magnitude 1, else the short number. Text count: changed decoded characters, written by the count helper. Changed bench cell: new value differs from current as a decoded number (NaN equal to NaN) or its bytes differ. Style: bold RED for a refused preview (wins over pending), else bold PURPLE while pending, bold GREEN while staged and not pending, dim for a clean row. Reuses the short number writer and changed-position count of the definition sheet and the count, changed-cell and max-delta helpers of the definition bench; does not reuse the unbounded general writer
examples: (T-1) number row current `10`, limits -40 and 150, decimals `1`, pending "25.5", preview decode `25.5` -> lines [`Δ +15.5 (+8.2% of range)`] in bold PURPLE
examples: (T-2) the same row staged at 25.5 and not pending -> lines [`Δ +15.5 (+8.2% of range)`] in bold GREEN
examples: (T-3) bit-mask row stored `12`, staged stored `200` -> lines [`Δ +188`]; enum row stored `1`, preview stored `3` -> lines [`Δ 1 → 3`]; text row of span `8`, current "ABC", preview "ABD" -> lines [`Δ 1 char`]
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
examples: (T-69) curve point 2 edited to `nan`, `inf`, `1_000` or two Arabic-Indic digits (texts float() reads, the number-text grammar refuses) -> `Δ cell [2] ✗ refused` then `✗ refused`, never a numeric delta or the not-finite form (E5 F-17: the cursor line parses with the encoder's `_parse_number_text`)
examples: (T-17) curve whose values are still decoding (values None) -> lines `[]`; curve staged with no edit whose staged values are still decoding -> lines `[]`
examples: (T-40) precedence pairs: FLOAT32 row current NaN, pending "abc", preview a Refusal -> lines [`✗ refused`] in bold RED; staged row whose span the image does not hold, pending "abc" -> lines [`✗ refused`] in bold RED; current NaN, new inf -> lines [`Δ n/a — current is NaN`]; clean FLOAT32 row current NaN -> lines [`Δ — nothing new on this row`] dim; clean row whose span the image does not hold -> lines [`Δ — nothing new on this row`] dim
examples: (T-41) bounded delta: FLOAT64 row no decimals, current `0`, new `1e300` -> lines [`Δ +1e+300`]; current `-1.7e308`, new `1.7e308` -> lines [`Δ n/a — not finite`]; current `0.0` staged as `-0.0`, limits 0 and 10 -> lines [`Δ +0 (+0% of range)`]; current `10`, new `12`, limits -inf and 150 -> lines [`Δ +2`]; limits 0 and 5e-324 -> lines [`Δ +2`]
examples: (T-70) FLOAT64 0 to 1e307, limits 0 and 1e308 -> `Δ +1e+307 (+10% of range)` (E5 F-19: the percent is delta / span * 100, so a finite percent survives when 100 * delta overflows)
examples: (T-42) cell numbers: curve point 3 current `0.05`, edit {(3,): "0.072"} -> lines [`Δ cell [3] 0.05 → 0.072  +0.022`, `max |Δ| 0.022 · 1 pending`]; point 3 current `0`, edit "0.00001" -> lines [`Δ cell [3] 0 → 1e-05  +1e-05`, `max |Δ| 1e-05 · 1 pending`]
examples: (T-43) bench cursor forms: curve point 4 outside the image, edit {(4,): "5"} -> first line `Δ cell [4] n/a — no current value`; point 2 edit "abc" -> lines [`Δ cell [2] ✗ refused`, `✗ refused`] in bold RED; decimals 2, point 0 current `24.6913`, edit "24.69" -> lines [`Δ cell [0] 24.7 → 24.7  -0.0013`, `max |Δ| 0.0013 · 1 pending`]; FLOAT32 curve staged with point 0 moved from `0.0` to `-0.0`, cursor (0, 0) -> lines [`Δ cell [0] 0 → 0  +0`, `max |Δ| 0 · 1 staged`]; staged curve whose changed bytes lie outside every element -> summary `max |Δ| n/a · 0 staged`
examples: (T-50) clean curve, point 0 current NaN, no edit, cursor (0, 0) -> lines [`Δ cell [0] unchanged`]; the same point with edit {(0,): "5"} -> first line `Δ cell [0] n/a — current is NaN`
examples: (T-44) text row of span `8`, current bytes `ABC\0XYZ\0`, staged bytes `ABC\0QQQ\0` -> lines [`Δ 0 chars`] (the decoded texts stop at the first NUL; the count is of decoded characters by ruling F-8)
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
func: one sheet row (E4 D-1: the bench Limits cell now reads the definition's limits; base painted `-` for every bench row, against R-PE-BENCH.17): mark, Parameter, Kind, Current, New, Unit, Limits, each followed by its gutter; New and the mark take the row's tone; a bench row's Limits is the bench range or no-limits form
examples: (T-26) clean number row, widths of view_width 50 -> New cell `·` padded to 7 cells, mark `  `
examples: (T-27) staged number row -> mark `●` and New cell in bold GREEN; pending row -> mark `◆` and New cell in bold PURPLE; pending row with a refused preview -> New cell in bold RED
examples: (T-28) curve row with limits 0 and 65535, Limits width 18 -> Limits cell `0 … 65.5k` then 9 spaces; curve row with no limits -> Limits cell `-` then 17 spaces
module: s19_app/tui/patch_four_base.py

StagingSheet.compose
req: R-PE-DEF.93, R-PE-DEF.120, R-PE-DEF.123, R-HYG.3
in: none
out: ComposeResult widgets
func: the left column (the grid container with horizontal overflow hidden, the hidden bar) and the right pane; changed to add one markup-free Delta Static between the target identity and the Phys row, composed hidden (display none) so it reserves no row; the Dec, Hex and UTF-8 base inputs stay OS-clipboard inputs
examples: (T-29) mount at 80x24, 118x54 and 220x60 -> the grid shows no horizontal scrollbar at each size, the header line is at most `50`, `77` and `145` cells
examples: (T-30) mount -> right-pane children in order: identity, Delta Static, Phys row, its was line, Dec row, Hex row, UTF-8 row, verdict, memory, buttons
examples: (T-31) the repository text-box census after the change -> `69` OS-clipboard single-line boxes and `0` stock inputs
examples: (T-45) mount at 80x24 with no row selected -> the Delta Static has display none and the Phys row's pane offset equals that of today's pane (no Delta Static)
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._paint_v2_pane
req: R-PE-DEF.120, R-PE-DEF.123, R-PE-BENCH.114
in: SheetRow? row; Preview? preview
out: None
func: paints the right pane; changed to write the lines of delta_lines for the selected row (with its pending text and bench state) into the Delta Static, joined by newlines, shown while there is at least 1 line; with no line (no row selected, a fallback row, a bench row not yet decoded) it empties the Static and hides it (display none)
examples: (T-32) 120x34, a FLOAT32 row over erased bytes `FF FF FF FF` selected (current NaN, limits -40..150, staged 25.5) -> pane lines start with the row name, the address line, then `Δ n/a — current is NaN`, then the Phys row (E4 F-B: DISPLAY_0001 of the DEFC fixture is s16 LINEAR, current 143.5, not NaN)
examples: (T-33) 120x34, CURVE_DEF_0002 selected with point 2 edited to 1200 -> after the identity lines `Δ cell [2] 24.7k → 1.20k  -23491` then `max |Δ| 23.5k · 1 pending`, then the Phys row
examples: (T-34) a staged curve selected with no bench edit -> the verdict line starts `● staged in patch script`
examples: (T-46) 80x24, a fallback row selected, then a bench row still decoding -> the Delta Static has display none and the Phys row's pane offset is the same as with no Delta Static
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

ArrayBenchSheet._paint
req: R-PE-BENCH.11
in: none
out: None
func: rebuilds each decoded bench row's summary strip for the Current width of this paint before the sheet repaints; changed so the per-name width cache holds the strip width each strip was built for (stored when the decode result is assigned, from the width _derive returns), and a strip is rebuilt only while that width differs from the strip width of the painted Current width (Current width minus the count's digits minus 2); a strip's cell length is never the test, since the strip often paints fewer blocks than its width
examples: (T-35) 100-element 1-D array (16 grid columns) summarised at view width 145, then resized to 50 -> Current cell is a strip of `2` blocks then ` 100`; resized to 77 -> a strip of `6` blocks then ` 100`; back to 145 -> a strip of `16` blocks then ` 100`; a second paint at 145 -> `0` strips rebuilt
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._derive
req: R-PE-BENCH.11
in: Definition definition; object decoded; BenchValues values
out: dict derived
func: derives axes, lo, hi, labels and the summary strip of a finished decode; changed to build the strip for the Current width of the grid as last painted, never a width read before the first layout, and to return that strip width in the derived result, the key the paint cache compares
examples: (T-36) a summary decode that started before the first layout (fallback width 111, Current 20) and ends after a paint at view width 50 (Current 7) -> derived strip of `2` cells for a 100-element array and derived strip width `2`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

test_tc_b97_04_no_unscoped_patch_rule_in_the_whole_stylesheet
req: R-PE.113
in: none
out: None
func: test-side change (verdict b, E3 F-1 option b): the module allow list of unscoped Patch selectors gains `#patch_sheet_body:focus`; styles.tcss is not edited, so the bare selector at its line 5341 stays and the 4 append-only prefix guards stay byte-equal
examples: (T-37) the stylesheet today -> stray unscoped Patch selectors `[]`; a stylesheet with a second unscoped Patch id selector added -> stray list of `1`
module: tests/test_b97_patch_editor.py

test_r_pe_114_allow_listed_patch_ids_have_one_builder
req: R-PE.114
in: none
out: None
func: new test: for every `#patch_*` id on the unscoped allow list, the product AST holds exactly 1 widget construction with that id (an `id=` keyword), so the unscoped style cannot reach a second widget; a query of the id elsewhere is not a construction
examples: (T-47) the product tree today -> `patch_sheet_body` built at `1` site (the staging sheet's compose), its navigation query not counted; a tree with a second widget built with id `patch_sheet_body` -> `2` sites, the test fails
module: tests/test_b97_patch_editor.py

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

test_r_pe_def_85_1_staging_sheet_line_names_the_keys
req: R-PE-DEF.85
in: none
out: None
func: test-side change (E3 F-6): the asserts that the STAGING SHEET line names `home` and `end` become asserts that it names neither
examples: (T-48) the help line of T-39 -> passes; the line with the Home and End sentence kept -> fails on its `home` assert
module: tests/test_b103_inc8_a3_help.py

test_at_b103_i8_6_help_window_shows_the_new_rows
req: R-PE-DEF.85
in: Path tmp_path
out: None
func: test-side change (E3 F-6): the R-PE-DEF.85/1 block drops the tokens `home` and `end` and asserts the shown STAGING SHEET row holds neither
examples: (T-49) the help window of the changed help steps -> passes; the help window with the Home and End sentence kept -> fails
module: tests/test_b103_inc8_at_help.py
