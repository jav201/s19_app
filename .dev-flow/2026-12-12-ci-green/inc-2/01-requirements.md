# Requirements, CI-green batch, increment 2 (Patch Editor sheet and bench)

## User stories

**US-3.** As an operator, I want every test failing on `main` resolved as a product fix or a test updated to an approved requirement, so that the suite is a trustworthy gate for the CDFX and curve-editor batches that follow.

**US-4.** As an operator, I want to see how far a staged or typed value moves from the current one, so that I catch a wrong edit before I stage or apply it.

## Scope

- In, product (verdict a): the Delta lines of the right pane (operator verdict R1-C, `prototype-verdict.md`); the no-position Limits cell of a value that is not finite; the bench summary strip built at the painted width; the scoped sheet-body focus rule; the staged verdict of a bench row in the right pane (triage note "matches image"); the help line that still names Home and End.
- In, canon (verdict b): the V1 rows and context entries that the approved R-PE-V2.7, R-PE-V2.9, R-NAV-N1.7, R-BD.5b and R-BE.8c contradict, amended or withdrawn below; Before and After of each are in `03-rulings.md`.
- In, tests updated to an approved requirement (verdict b, no product change): the 17 geometry ids of `failing-ids.txt` cite R-PE-DEF.89 and R-PE-DEF.93; the 9 rail and header ids cite R-NAV-N1.7 (tab order and busy-title rooms re-derived from the painted width, 71, 111 and 213 cells, never hand-counted); the 4 landing-pane ids cite R-PE-DEF.1.1 (AT-B97-01 scrolls the ledger to reach all 6 entries); the 2 clipboard census ids cite R-HYG.3.
- In, tests rewritten to the pane form (verdict a): the 4 Delta ids (`24_4`, `15_16_18`, `22_6`, `25_3`) cite R-PE-DEF.26 and R-PE-BENCH.16.1 to R-PE-BENCH.16.8; `25_3` selects the row first, because the pane shows the Delta of the selected row only (the trade-off the operator accepted with R1-C).
- Worker groups: G1 owns the right pane, the Limits cell and the bench strip (3 source files); G2 owns the stylesheet rule and the help line (2 source files).
- Out: the canon fold (batch end); the R-PE-BENCH.105 rule, which states no room (only its tests change); the formula-bar and op-line rows the V2 layout hides (reported to the conductor for a ruling, not amended here).

## Definitions

- Glyph tokens. The requirement lint holds statements to ASCII and a closed symbol list, so inside a code span `{Delta}` stands for the one character Δ (U+0394) and `{dot}` for the one character · (U+00B7). The system writes the characters themselves.
- Right pane: the live 4-base editor beside the sheet grid (R-PE-V2.9). Target identity: its first lines, the row name (with the cursor where of a bench row) and the address, type and formula line.
- New value of a row: the preview's decode while the row is pending, else its staged value. Signed delta: new minus current physical value, written with the definition's decimals when it has them, else as an integer when whole, else with up to 10 significant digits, with `+` before a text that does not start with `-`. Signed percent: 100 times the delta over (upper minus lower), one decimal, signed the same way.
- Delta line of a number row: `Δ <signed delta> (<signed percent>% of range)` while both limits exist and upper is greater than lower, else `Δ <signed delta>`. Bit-mask row: `Δ <signed field delta>`, new stored field minus current stored field. Enum row: `Δ <current stored> → <new stored>`. Text row: `Δ <n> chars`, n the span positions whose byte changes, each text NUL-padded to the span.
- Cursor-cell Delta line of a bench row: `Δ cell <where> <current> → <new>  <signed delta>` (two spaces before the signed delta) while the cursor cell has a new value that differs from its current value, else `Δ cell <where> unchanged`. `<where>`: the where of CTX-PE-BENCH of the cursor cell alone. `<current>` and `<new>`: short numbers of CTX-PE-DEF. New value of a cell: its bench-edit result while the bench edit holds the cell, else its staged value.
- Summary line of a bench row: `max |Δ| <value> · <n> staged` or `max |Δ| <value> · <n> pending`. `<n>`: the changed cells, those of the bench edit whose text differs from the current text while a bench edit exists, else the elements whose staged value differs from the current value (NaN equals NaN). `<value>`: the short number of the greatest absolute difference over the changed cells whose current and new values are both finite.
- Fitted grid widths for the view width V: a = max(40, V − 8); Kind = Unit = 5 when a < 52, else 6; r = max(30, a − Kind − Unit); Parameter = max(10, floor(0.28 r)); Current = New = max(7, floor(0.22 r)); Limits = max(6, r − Parameter − Current − New). No Delta column. The grid width G = 2 + the sum of (width + 1) over the six columns equals V for every V of 48 or more. Measured V: 50 at 80x24, 77 at 118x54, 145 at 220x60.
- Limits cell of width w: slot s = 4 cells while w < 20, 5 while w < 26, else 6; track t = w − 2s − 2 cells.
  - Track form, while w >= 15 and both limits are finite with upper greater than lower: lower slot, a space, the track, a space, upper slot. A slot holds the limit's short number right-aligned, or its exponent form of CTX-PE-DEF when the short number is wider than s. The track is `├`, `─` repeated, `┤`; `●` at the current value and `◆` at the new value, a value in range on cell min(t − 2, max(1, 1 + round(pos × (t − 3)))), a value below lower `◀` on cell 0, above upper `▶` on cell t − 1, a second mark on a taken cell one cell right (one left from cell t − 2).
  - No-position form: the track form's slots around the track `├`, `─` repeated, `?` on cell floor((t − 1) / 2), `┤`, with no `●`, `◆`, `◀` or `▶`. At t = 18 it is the V1 form (`?` on cell 8).
  - Compact form (the range form of CTX-PE-DEF for a sheet row): `<short lower>…<short upper>`, left-aligned and cut to w cells, while w < 15, while upper is not greater than lower, or while a limit is not finite.
  - No-limits form: w cells blank but `-` at offset floor((w − 1) / 2).
  - Bench range form: `<short lower> … <short upper>`; bench no-limits form: `-` at offset 0; each cut to w cells, then padded with spaces.

## Requirements

Amended rows keep their canon ids; a split keeps the parent id withdrawn with children `.1` to `.n`; new ids continue each family. The Before text of each is in `03-rulings.md`.

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PE-DEF.1.1 | While the Patch script tab is shown, the system shall give the landing pane 6 rows and the staging sheet every row that the other shown regions leave. [US-3] | 3/3 sizes 80x24, 118x54 and 220x60 give a landing pane of 6 rows | a mutant that gives the landing pane 9 rows on the Patch script tab |
| R-PE-DEF.85 | The system shall state in the Patch Editor's help section that in the staging sheet ↑ and ↓ select a row, Enter moves to the formula input, ← and → choose an enum entry, and Escape returns from the formula input to the sheet. [US-3] | 1/1 help line names the four keys and names neither Home nor End | a mutant that keeps the Home and End sentence in the help line |
| R-PE-DEF.89 | The system shall give the sheet's columns the fitted grid widths of the Definitions for the view width. [US-3] | 3/3 view widths 50, 77 and 145 give Parameter, Kind, Current, New, Unit and Limits of (10, 5, 7, 7, 5, 8), (15, 6, 12, 12, 6, 18) and (35, 6, 27, 27, 6, 36) | a mutant that returns the fixed 143-cell widths at every view width |
| R-PE-DEF.92 — Withdrawn | Superseded by R-PE-V2.9 and the amended R-PE-DEF.93: the grid is never wider than the view, so no scrollbar row exists. [US-3] | n/a | n/a |
| R-PE-DEF.93 | The system shall show no horizontal scrollbar under the sheet rows at any view width. [US-3] | 3/3 sizes 80x24, 118x54 and 220x60 show no horizontal scrollbar and a header line no wider than the view width | a mutant that turns the grid's horizontal scrollbar on with 143-cell rows |
| R-PE-DEF.94 — Withdrawn | Superseded by R-PE-V2.9 and the amended R-PE-DEF.93: with no horizontal scroll range, Home and End have no grid position to reach. [US-3] | n/a | n/a |
| R-PE-DEF.104 | The system shall place every limits cell's slots, track and marks at the offsets of the track form of the Definitions for its Limits width. [US-3] | 3/3 Limits widths 15, 18 and 36 give slots of 4, 4 and 6 cells and tracks of 5, 8 and 22 cells | a mutant that keeps the fixed 34-cell offsets at every width |
| R-PE-DEF.105 | If a limit's short number is wider than its slot, then the system shall write the limit in its exponent form of CTX-PE-DEF in its slot. [US-3] | 1/1 upper limit 65535 in a Limits cell of 18 cells shows `7e4` in its 4-cell slot | a mutant that cuts the short number at the slot width instead |
| R-PE-DEF.114 | If a row's limits cell is in the track form and its current or new value, or the position of a value in range, is not a finite number, then the system shall show the cell in the no-position form of the Definitions. [US-3] | 3/3 cells of 18 cells with limits -40 and 150 (current NaN; current NaN and new 25.5; current 10 and new infinite) show `?` on track cell 3 and no current or new mark | a mutant that leaves out a mark that is not finite and draws the plain track |
| R-PE-BENCH.11 | The system shall show a summarised bench row's Current cell as its summary strip and its element count. [US-3] | 3/3 view widths 50, 77 and 145, each reached by a resize after the summary decode, paint a 100-element array's Current cell as its whole strip then ` 100` | a mutant that keeps the summary strip built for the first painted Current width |
| R-PE-BENCH.17 | The system shall show a bench row's Limits cell in the bench range form of the Definitions, or in its bench no-limits form without both limits. [US-3] | 2/2 bench rows: limits 0 and 65535 show `0 … 65.5k`, no limits show `-` at offset 0 | a mutant that paints the scalar track form on a bench row |
| R-PE.113 | The system shall scope every stylesheet rule that names a Patch Editor widget id or class under the Patch Editor panel, apart from the four shared Patch class rules. [US-3] | 1/1 sheet-body focus selector carries the Patch Editor panel root and no other Patch selector of the stylesheet lacks it | a mutant that restores the unscoped sheet-body focus selector |
| R-HYG.3 | The system shall give the Patch Editor's Dec, Hex and UTF-8 base inputs the OS clipboard paste and copy of every other single-line text box. [US-3] | 69/69 single-line boxes of the text-box census are OS-clipboard boxes and none is a stock input | a mutant that builds the Hex base input as a stock input |
| R-PE-DEF.26 | While the selected row is a staged or pending number, bit-mask, enum or text row, the system shall show its Delta line of the Definitions in the right pane. [US-4] | 4/4 kinds give the exact Delta line: number 10 to 25.5 with limits -40 and 150 and 1 decimal, bit mask 12 to 200, enum 1 to 3, text with 1 changed byte | a mutant that computes the delta as current minus new |
| R-PE-DEF.27 | If the selected row is pending and its preview is a refusal, then the system shall show the Delta line `✗ refused`. [US-4] | 1/1 number row with the formula text `abc` shows the exact line | a mutant that shows the formula text instead of the refused line |
| R-PE-DEF.28 — Withdrawn | Split into R-PE-DEF.28.1 (the New cell) and R-PE-DEF.28.2 (the right pane), the Delta column being gone (operator verdict R1-C). [US-4] | n/a | n/a |
| R-PE-DEF.28.1 | While a row is neither staged nor pending, the system shall show `{dot}` in its New column. [US-4] | 1/1 clean row shows the dot alone in its New cell | a mutant that shows the current value text in the New cell of a clean row |
| R-PE-DEF.28.2 | While the selected number, bit-mask, enum or text row is neither staged nor pending, the system shall show the Delta line `{Delta} — nothing new on this row`. [US-4] | 1/1 clean number row shows the exact line | a mutant that shows no Delta line for a clean row |
| R-PE-DEF.77 | If the selected staged or pending number row lacks a limit or its upper limit is not greater than its lower limit, then the system shall show its Delta line without the percent part. [US-4] | 2/2 rows with current 10 and new 12 (no limits; limits 5 and 5) show `Δ +2` | a mutant that divides by the span when the upper limit equals the lower limit |
| R-PE-DEF.98 | While a row is staged and not pending, the system shall paint its New cell, its mark's `●`, its track's new-value mark and its pane Delta lines in the staged style. [US-4] | 4/4 elements of a staged row in bold GREEN | a mutant that paints the pane Delta line of a staged row dim |
| R-PE-DEF.99 | While a row is pending, the system shall paint its New cell, its mark's pending glyph, its track's new-value mark and its pane Delta lines in the pending style. [US-4] | 4/4 elements of a pending row in bold PURPLE | a mutant that paints the pane Delta line of a pending row in the staged style |
| R-PE-DEF.100 | If a pending row's preview is a refusal, then the system shall paint its New cell and its pane Delta line in the refused style. [US-4] | 2/2 elements in bold RED | a mutant that paints the refused Delta line in the pending style |
| R-PE-DEF.118 | If the selected staged or pending number row's current value is NaN, then the system shall show the Delta line `{Delta} n/a — current is NaN`. [US-4] | 1/1 erased FLOAT32 row (current NaN) staged at 25.5 shows the exact line | a mutant that writes the delta of a NaN current as a signed NaN |
| R-PE-DEF.119 | If the selected staged or pending number row's current value is infinite or its new value is not finite, then the system shall show the Delta line `{Delta} n/a — not finite`. [US-4] | 2/2 rows (current infinite and new 1; current 1 and new infinite) show the exact line | a mutant that subtracts infinite values into a signed delta |
| R-PE-DEF.120 | The system shall show the selected row's Delta lines in the right pane directly under its target identity, the cursor-cell line before the summary line. [US-4] | 3/3 rows at 120x34 (a pending number row, the NaN row, a curve with a pending edit) show their Delta lines after the identity lines and before the Phys line | a mutant that paints the Delta lines after the memory strip |
| R-PE-DEF.121 | If the selected staged or pending number, bit-mask, enum or text row has no decoded current value, then the system shall show the Delta line `{Delta} n/a — no current value`. [US-4] | 1/1 staged number row whose span the image does not hold shows the exact line | a mutant that shows the nothing-new line for a staged row with no current value |
| R-PE-DEF.122 | While the selected row has the fallback operations, the system shall show no Delta line. [US-4] | 1/1 fallback row shows no line that starts with the Delta sign | a mutant that shows the nothing-new line for a fallback row |
| R-PE-BENCH.16 — Withdrawn | Split into R-PE-BENCH.16.1 to R-PE-BENCH.16.8: the bench Delta moved from the sheet's Delta column to the right pane (operator verdict R1-C). [US-4] | n/a | n/a |
| R-PE-BENCH.16.1 | While a bench row is selected and its values are decoded, the system shall show its cursor-cell Delta line of the Definitions. [US-4] | 3/3 cursor cells of a curve whose point 2 holds 24691 (edit 1200; staged 1200; no new value) show `Δ cell [2] 24.7k → 1.20k  -23491` twice, then `Δ cell [2] unchanged` | a mutant that takes the cell's new value from the image instead of the edit or the staged record |
| R-PE-BENCH.16.2 | If the cursor cell of the selected bench row has a new value and a current value of NaN, then the system shall show the cursor-cell line `{Delta} cell <where> n/a — current is NaN`. [US-4] | 1/1 curve point 0 with current NaN and edit 5 shows `Δ cell [0] n/a — current is NaN` | a mutant that subtracts a NaN current into a signed delta |
| R-PE-BENCH.16.3 | If the cursor cell of the selected bench row has a new value and its current value is infinite or its new value is not finite, then the system shall show the cursor-cell line `{Delta} cell <where> n/a — not finite`. [US-4] | 1/1 map cell x1 y2 with an infinite current value and edit 5 shows `Δ cell [x1,y2] n/a — not finite` | a mutant that subtracts an infinite current into a signed delta |
| R-PE-BENCH.16.6 | If no changed cell of the selected bench row has a finite current value and a finite new value, then the system shall write `n/a` as the value of its summary line. [US-4] | 1/1 curve whose only edited point has a NaN current shows the summary value `n/a` with n 1 | a mutant that writes 0 as the value when no pair is finite |
| R-PE-BENCH.16.7 | If the last preview of the selected bench row's bench edit is a refusal, then the system shall show the summary line `✗ refused`. [US-4] | 1/1 refused bench preview shows the exact line after the cursor-cell line | a mutant that shows the pending summary line after a refused preview |
| R-PE-BENCH.16.8 | While the selected bench row's values are not decoded, the system shall show no Delta line. [US-4] | 1/1 bench row held in its decode shows no line that starts with the Delta sign | a mutant that shows a cursor-cell line from values not yet decoded |
| R-PE-BENCH.114 | While the selected bench row has no bench edit and a byte of its span differs between the staged overlay and the image, the system shall show the pane verdict `● staged in patch script`. [US-4] | 2/2 bench rows (a staged record; a raw bytes entry over the row) show the verdict, and neither shows `✓ matches image` | a mutant that keeps the matches-image verdict for a staged bench row |

### R-PE-BENCH.16.4 Summary line, staged

- **Story:** US-4
- **Statement:** While the selected bench row has no bench edit and its staged values are decoded and differ from its current values, the system shall show the summary line `max |{Delta}| <value> {dot} <n> staged`.
- **Pass threshold:** 1/1 curve staged with point 0 moved from 24691 to 1200 shows `max |Δ| 23.5k · 1 staged`
- **Negative control:** a mutant that counts every element of the span as a changed cell

### R-PE-BENCH.16.5 Summary line, pending

- **Story:** US-4
- **Statement:** While the selected bench row holds a bench edit, the system shall show the summary line `max |{Delta}| <value> {dot} <n> pending`.
- **Pass threshold:** 1/1 curve with point 2 edited from 24691 to 1200 shows `max |Δ| 23.5k · 1 pending`
- **Negative control:** a mutant that shows the staged summary while a bench edit is pending

## Slice

| Function | File | Requirements |
|---|---|---|
| delta_lines (new) | s19_app/tui/patch_four_base.py | R-PE-DEF.26, R-PE-DEF.27, R-PE-DEF.28.2, R-PE-DEF.77, R-PE-DEF.98, R-PE-DEF.99, R-PE-DEF.100, R-PE-DEF.118, R-PE-DEF.119, R-PE-DEF.121, R-PE-DEF.122, R-PE-BENCH.16.1, R-PE-BENCH.16.2, R-PE-BENCH.16.3, R-PE-BENCH.16.4, R-PE-BENCH.16.5, R-PE-BENCH.16.6, R-PE-BENCH.16.7, R-PE-BENCH.16.8 |
| adaptive_limits_cell | s19_app/tui/patch_four_base.py | R-PE-DEF.104, R-PE-DEF.105, R-PE-DEF.114 |
| four_base_for_row | s19_app/tui/patch_four_base.py | R-PE-BENCH.114 |
| fit_v2_widths (unchanged, canon amended) | s19_app/tui/patch_four_base.py | R-PE-DEF.89 |
| v2_row_line (unchanged, canon amended) | s19_app/tui/patch_four_base.py | R-PE-DEF.28.1, R-PE-DEF.98, R-PE-DEF.99, R-PE-DEF.100, R-PE-BENCH.17 |
| StagingSheet.compose | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PE-DEF.93, R-PE-DEF.120, R-HYG.3 |
| StagingSheet._paint_v2_pane | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PE-DEF.120, R-PE-BENCH.114 |
| ArrayBenchSheet._paint, ArrayBenchSheet._derive | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-BENCH.11 |
| sheet-body focus rule | s19_app/tui/styles.tcss | R-PE.113 |
| landing-pane height rules (unchanged, canon amended) | s19_app/tui/styles.tcss | R-PE-DEF.1.1 |
| Patch Editor help steps | s19_app/tui/window_help.py | R-PE-DEF.85 |
