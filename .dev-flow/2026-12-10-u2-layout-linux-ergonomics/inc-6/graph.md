# Code-Wire delta — Batch B U2 Inc 6 Final 1-Cell Glyphs → Repo-Wide `tui_lint --strict` `0E/0W` (`UX-17` part 3)

Stage E2 (E3 rulings `R1`–`R5` folded). Base `feat/u2-layout-linux-ergonomics @ 5f05955c2` (batch base `main @ a2188388c`). Source file budget: `4/4` (`s19_app/tui/legend.py`, `s19_app/tui/rail.py`, `s19_app/tui/segment_split_view.py`, `s19_app/tui/services/flow_report_service.py`).

**Shared interfaces & invariants preserved:**
- `legend.py` keeps all `LegendLine` roles (`ROLE_LINE`, `ROLE_CAPTION`, `ROLE_WARNING_SAMPLE`), card keys, and orange3 reconciliation text while aligning all 6 warning glyphs with Inc 5 (`"!"`).
- `rail.py` keeps `RAIL_ENTRIES` order/length (`10`), `ascii_glyph == "C"`, and `label == "Checks"` while matching `top_menu.py:126` (`"▪"`) and keeping all 12 `RAIL_ENTRIES_B94` glyphs pairwise distinct.
- `segment_split_view.py` keeps `SplitJoinWindow._state_text(plan)` signature, priority order (conflict > guard > empty > ready), styles (`S_WARN_B` / `S_DIM`), confirm flags `(False, True, True, False)`, and 26-cell floor width.
- `flow_report_service.py` keeps `_STATUS_GLYPH` closed over the 5 `BLOCK_STATUS_*` keys, aligns `BLOCK_STATUS_ERROR` with `flow_screens.py:402-405` (`"✗"`, E3 `R2`), and shares `_STATUS_GLYPH` by object identity with `flow_fused_report_service.py:50`.
- Pure CRLF preserved on `legend.py`, `rail.py`, and `segment_split_view.py`; pure LF on `flow_report_service.py`; `0` new `S19TuiApp` `self.*` attrs; `SCREENS_MODULES_AT_BASE` untouched.

## Nodes

legend.single_cell_bang_examples
req: R-U2.29, R-U2.33
in: _workspace_lines (line 589), _mac_lines (lines 717, 752, 757, 762), _issues_lines (physical line 796 inside AST line 795 literal)
out: All 6 warning example glyphs updated from U+26A0 to 1-cell "!" matching Inc 5 live screens; 0E/0W on tui_lint --strict
func: Replace all six occurrences of `⚠` (U+26A0) across _workspace_lines (line 589: "!4 OOO"), _mac_lines (line 717: "! out-of-image", line 752: "! VVT_TEMP", line 757: "the MAC cue: !", line 762: "(✗ ! ✓ ·)"), and _issues_lines (line 796: "!/• head W/I groups") with 1-cell "!". Preserve pure CRLF.
module: s19_app/tui/legend.py
examples: (R-U2.29/1) Legend cards for workspace, mac, and issues contain "!" examples and 0 U+26A0

rail.checks_single_cell_square
req: R-U2.30, R-U2.33
in: RAIL_ENTRIES checks entry (line 89) and mapping comment (line 79)
out: 1-cell "▪" (U+25AA) matching top_menu.py:126 and pairwise distinct across all 12 RAIL_ENTRIES_B94 entries; 0E/0W on tui_lint --strict
func: Change `RailEntry("checks", "☑", "C", "Checks")` at line 89 to `RailEntry("checks", "▪", "C", "Checks")` and update the doc comment at line 79 from `Checks=(U+2611,C)` to `Checks=(U+25AA,C)`. Preserve pure CRLF.
module: s19_app/tui/rail.py
examples: (R-U2.30/1) RAIL_ENTRIES checks entry has glyph=="▪", ascii_glyph=="C", matches top_menu.SCREEN_BY_KEY["checks"].glyph, mounted #rail_item_checks renders "▪"/"C", and all 12 RAIL_ENTRIES_B94 glyphs are unique

segment_split_view.state_text_bang
req: R-U2.31, R-U2.33
in: SplitJoinWindow._state_text (lines 1849, 1854, 1862) and module docstring (line 30)
out: 1-cell "!" prefix on conflict-abort, span-guard, and empty-file state lines preserving S_WARN_B/S_DIM spans and confirm bools; 0E/0W on tui_lint --strict
func: In SplitJoinWindow._state_text(), replace `⚠ ` with `! ` at lines 1849 (conflict clobber), 1854 (span GUARD), and 1862 (empty files), plus update module docstring line 30 (`! GUARD`). Preserve pure CRLF.
module: s19_app/tui/segment_split_view.py
examples: (R-U2.31/1) _state_text returns ("! 4 B would clobber source — abort on export", False), ("! GUARD  1.00 MiB span — e will ask", True), ("! 2 empty files — 0 B of source — e will ask", True)

flow_report_service.error_ballot_x
req: R-U2.32, R-U2.33
in: _STATUS_GLYPH[BLOCK_STATUS_ERROR] (line 145)
out: 1-cell "✗" (U+2717) matching flow_screens._BLOCK_STATUS_GLYPH and propagated to flow_fused_report_service; repo-wide tui_lint --strict s19_app/tui reaches 0 errors, 0 warnings
func: In _STATUS_GLYPH (line 145), replace `BLOCK_STATUS_ERROR: "✖"` (U+2716) with `BLOCK_STATUS_ERROR: "✗"` (U+2717). Preserve pure LF.
module: s19_app/tui/services/flow_report_service.py
examples: (R-U2.32/1) _STATUS_GLYPH[BLOCK_STATUS_ERROR] == "✗", compose_flow_report & compose_flow_report_html emit "✗ error" with 0 U+2716, and repo-wide tui_lint --strict s19_app/tui exits 0 with 0 errors and 0 warnings
