# INC 2b — Compare Hub & M3 MAC Compare Panel (Wave 1.2): Requirements (E1)

Batch `2026-12-07-compare-cdfx-reports`, increment 2b. Canon module: **S14** (`REQUIREMENTS.md`). Plan: `../PLAN.md`. Interfaces: `../interfaces.md`.

## User Stories

### US-CMP-03 — Side-by-side MAC Compare workbench (M3)
As an operator in `#screen_diff`, I want a zero-extra-row Compare Hub (`Images | A2L | MAC`) with lockstep-synchronized MAC A / MAC B tables, offset delta column, filter chips, row copy, and report export, so I can inspect symbol shifts without shrinking the existing A2B Image Diff screen.

## Scope & Slice

- **Source files (4 / 4 max):**
  - `s19_app/tui/screens_directionb/mac_compare.py` (`DiffHubHeader`, `MacComparePanel`)
  - `s19_app/tui/app/compose_screens.py` (`_compose_screen_diff`)
  - `s19_app/tui/app/checks_diff.py` (`_set_diff_hub_mode`, `on_diff_hub_header_mode_selected`, `on_mac_compare_panel_compare_requested`, `on_mac_compare_panel_report_requested`, `on_mac_compare_panel_copy_requested`)
  - `s19_app/tui/styles.tcss` (Compare Hub header & M3 MAC Compare styles)
- **Out of scope:** A2L Compare panel (`inc-4`), frozen engine files.

## Requirements

| Id | Form | Requirement | Numeric pass threshold | Negative control planned for E4 | US |
|---|---|---|---|---|---|
| R-MAC-CMP.9 | While | While `#screen_diff` is displayed, the system shall keep `#diff_hub_header` at height 1 row beside the `Images`, `A2L`, and `MAC` mode chips and toggle the matching mode pane exclusively when a chip is selected. | 3/3 (`hdr.region.height == 1`, `Images`/`MAC`/`A2L` visibility mutually exclusive) | Force `#diff_hub_header` to `height: 3;` in `styles.tcss` → height==1 assertion fails → RED | US-CMP-03 |
| R-MAC-CMP.10 | When | When the operator moves the cursor in either side-by-side MAC Compare table, the system shall synchronize the sibling table's cursor to the same row index without feedback recursion. | 3/3 (5 aligned rows in both tables, moving Table A to row 2 moves Table B to row 2) | Disable `other.move_cursor(row=idx)` in `on_data_table_row_highlighted` → synced row stays 0 → RED | US-CMP-03 |
| R-MAC-CMP.11 | When | When the operator selects a MAC Compare status filter chip, the system shall filter both synchronized tables to matching rows only. | 3/3 (clicking `Moved` reduces both tables from 5 rows to 1 moved row) | Ignore `self._filter_key` in `_filtered_rows` → Moved filter keeps 5 rows → RED | US-CMP-03 |
| R-MAC-CMP.12 | When | When the operator triggers MAC report export or copies a highlighted MAC diff row, the system shall write Markdown and HTML reports via `artifact_diff_report_service` and copy tab-separated row fields via the OS clipboard seam. | 3/3 (1 `.md` + 1 `.html` written, status confirms path, copied payload carries `\t`) | Drop `self.post_message(self.CopyRequested(payload))` → copied_payloads empty → RED | US-CMP-03 |
| R-MAC-CMP.13 | If | If a MAC comparison request is refused while a previous valid comparison is displayed, then the system shall surface the refusal in the status bar without clearing or crashing the panel. | 3/3 (same-file retry surfaces `"Refused:"` in `#mac_cmp_status`) | Return early without calling `panel.set_status` on refusal → refusal text missing → RED | US-CMP-03 |
| R-MAC-CMP.14 | When | When hostile Rich markup appears in MAC input lines and when the terminal is sized at `80x24` or `120x34`, the system shall render hostile brackets literally (`C-17`) and keep non-zero table geometry at both widths with narrow mode active below panel width 85. | 3/3 (literal markup in note, `wa,ha,wb,hb > 0` at `80x24` & `120x34`, `mac-cmp-narrow` toggled correctly) | Change `_MAC_COMPARE_NARROW_COLS = 85` to `200` → 120x34 wrongly gets narrow class → RED | US-CMP-03 |
