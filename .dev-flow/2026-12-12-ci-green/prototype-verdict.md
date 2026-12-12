# Prototype round verdict (operator, 2026-12-12)

Round: /tui-design sub-shape A, real S19TuiApp with only the decided parts patched; 66 headless SVG frames at 80x24 and 120x34 (gitignored `prototypes/ci_green_round/decision.html`). Real-terminal PNGs declined by the operator ("SVG frames are enough").

| Decision | Verdict | Consequence |
|---|---|---|
| R1 Δ after the V2 sheet dropped it | C — Δ for the cursor cell in the right V2 pane, plus the summary line `max \|Δ\| <value> · <n> staged`; "Δ n/a — current is NaN" when not computable | inc-2: product change; canon R-PE-DEF.26-.28/.98-.100 and R-PE-BENCH.16 reworded to the pane form |
| R5 focus cue shifting Flow cards | A — the left column always reserved, dim unfocused, accent focused (one shared rule for the panels) | inc-3: product change, geometry-neutral |
| R7 folder entry with no project | A + toast — dimmed, tooltip, a click answers with a toast (`markup=False`); palette entry "Open project folder" | inc-3: product change; R-CHIP-001.4 (disabled swallows the press) and .14 (tooltip text false for flows/session) amended |

Unvalidated coordinates (from the round): MAP and VAL_BLK rows with Δ staged, a refused preview, the R5 rule on Patch/Check/Map panels, the Patch Editor no-project chip, busy states, widths other than 80 and 120.
