# INC 7b — E5 Independent Code & Security Review Summary

- **Reviewer:** Independent read-only `research` subagent (`d91d6472`)
- **Initial verdict:** CONDITIONAL — 0 production blockers; 1 BLOCKER (test-only vacuous `detail_pane.border_title` C-17 oracle), 2 MAJOR (missing `_log_report_event` oracle + broken Mutant 1 anchor in `mutant_runner.py`), 4 MINOR.
- **Post-fix verdict:** APPROVED — BLOCKER, both MAJORs, and all 4 MINORs resolved and re-verified (`2 passed`, `7/7 KILLED`, `tui_lint 0/0`, `tui_audit 0/0` at `80x24` & `120x34`).

## Findings & Resolutions

1. **BLOCKER (test-only) — Vacuous `R-RPT-HUB.12` `border_title` & table-cell C-17 oracle:**
   - **Resolution:** Updated entry 0 in `tests/test_tui_report_hub.py` to carry hostile `title="[@click=app.quit]PWN[/]"` (23 chars <= 26) and hostile `category="[red]X[/]"`, asserting literal rendering and zero `@click` spans in both `detail_pane._border_title` and `#rpt_hub_table` row 0 (`R-RPT-HUB.12-raw-border-title` verified **KILLED**).
2. **MAJOR-1 — Missing `_log_report_event` audit oracle (`R-RPT-HUB.10`):**
   - **Resolution:** Added `_log_report_event` spy in `test_r_rpt_hub_8_9_10_11_end_to_end` asserting `("reports_hub", ..., "ok", ok=True)` on batch completion and `("reports_hub", ..., "refused", ok=False)` on refusal.
3. **MAJOR-2 — Mutant 1 anchor mismatch in `inc-7b/evidence/mutant_runner.py`:**
   - **Resolution:** Matched exact `navigation.py:194-198` block and executed full 7-mutant battery (`7/7 KILLED, 0 SURVIVED`).
4. **MINOR-1..4:**
   - Drove `panel.set_status(_HOSTILE_REASON, "warning")` and asserted literal brackets + zero `@click` spans in `#rpt_hub_status`.
   - Tightened `reports.py:1863` to `ok=(written_count > 0 and failed == 0)` so partial failures log at `WARNING`.
   - Updated `report_hub.py:648` to pass `safe_text(str(message))` (`Text`) directly into `Static.update(...)`.
   - Added empty-destination no-project refusal assertion to `test_r_rpt_hub_8_9_10_11_end_to_end`.
