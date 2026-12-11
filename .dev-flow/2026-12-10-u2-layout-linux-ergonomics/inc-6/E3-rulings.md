# Inc 6 E3 Design Review Rulings — Final 1-Cell Glyphs → Repo-Wide `tui_lint --strict` `0E/0W` (`UX-17` part 3)

- **Reviewer:** Independent `research` subagent (`61073677-cbb5-4b9e-9593-0530a927a0e5`)
- **Verdict:** **`GO WITH RULINGS`** (`R1`–`R5`, all folded into `01-requirements.md`, `02-test-cases.md`, and `graph.md` before E4)

| Ruling | Disposition | Folded Into |
|---|---|---|
| **R1** — Fix `#rail_checks` → `#rail_item_checks` (`rail.py:153`), verify `RAIL_ENTRIES` (`len == 10`) & `RAIL_ENTRIES_B94` (`len == 12`, pairwise distinct) + `top_menu.SCREEN_BY_KEY["checks"].glyph == "▪"` | **Adopted** | `02-test-cases.md` (`R-U2.30/1`), `graph.md` |
| **R2** — Pin exact `FlowReportState` + `compose_flow_report(state, ts)` + `compose_flow_report_html(state, ts)` API, full 5-key `_STATUS_GLYPH` equality, object identity with `flow_fused_report_service._STATUS_GLYPH`, and `flow_screens.py:402-405` citation | **Adopted** | `01-requirements.md` (`R-U2.32`), `02-test-cases.md` (`R-U2.32/1`), `graph.md` |
| **R3** — Tighten `R-U2.31/1` to test conflict > guard > empty priority overlap, `_armed=False` & `_armed=True`, singular `1 empty file` vs plural `2 empty files`, `S_WARN_B`/`S_DIM` spans, and full-file `0` `U+26A0` | **Adopted** | `02-test-cases.md` (`R-U2.31/1`) |
| **R4** — Note `legend.py` AST line `795` / physical line `796`, inspect all 4 `LEGEND_EXAMPLES` keys + `ROLE_WARNING_SAMPLE` (`"! VVT_TEMP"`), define `_has_pure_lf` rejecting bare `\r`, and assert exact `{"errors": 0, "warnings": 0, "findings": []}` | **Adopted** | `01-requirements.md` (`R-U2.29`, `R-U2.33`), `02-test-cases.md` (`R-U2.29/1`, `R-U2.33/1`), `graph.md` |
| **R5** — Update measured SVG snapshot drift count to `19 of 29` (`10` `80x24` baselines clip below `Flow`) and note remaining legacy docstring lines (`test_b101_inplace_views.py:1377,1406`, `test_b101_split_join_band.py:433`, `test_b101_inc13_perf.py:267`) | **Adopted** | `01-requirements.md` (Legacy Test Updates & Snapshot Drift Note) |
