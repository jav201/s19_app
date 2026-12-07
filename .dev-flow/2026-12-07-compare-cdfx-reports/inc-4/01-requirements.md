# INC 4 — A2L Compare A3 TUI Panel inside Compare Hub (Wave 2.2): Requirements (E1)

Batch `2026-12-07-compare-cdfx-reports`, increment 4. Canon module: **S14** (`REQUIREMENTS.md`). Plan: `../PLAN.md`. Interfaces: `../interfaces.md`.

## User Stories

### US-CMP-05 — Address-space map & dual-mirror A2L Compare workbench (A3)
As an operator in Compare Hub `A2L` mode, I want a visual ECU address-space shift map, risk-tier filter bar, symbol picker, and side-by-side Baseline A vs Candidate B attribute mirror with row copy and report export, so I can triage A2L revisions quickly.

## Scope & Slice

- **Source files (4 / 4 max):**
  - `s19_app/tui/screens_directionb/a2l_compare.py` (`A2lComparePanel`)
  - `s19_app/tui/app/compose_screens.py` (mount `A2lComparePanel` in `#screen_diff`, replacing `#a2l_compare_placeholder`)
  - `s19_app/tui/app/checks_diff.py` (`_set_diff_hub_mode` for `"a2l"`, `on_a2l_compare_panel_compare_requested`, `on_a2l_compare_panel_report_requested`, `on_a2l_compare_panel_copy_requested`)
  - `s19_app/tui/styles.tcss` (A3 Address-Space Map & Dual Mirror layout styles)
- **Out of scope:** Frozen `s19_app/tui/a2l.py`; CDFX import (`inc-5`/`inc-6`).

## Requirements

| Id | Form | Requirement | Numeric pass threshold | Negative control planned for E4 | US |
|---|---|---|---|---|---|
| R-A2L-CMP.12 | When | When the operator selects the `A2L` chip in `#diff_hub_header`, the system shall display `#a2l_compare_panel` exclusively while keeping `#diff_hub_header` height equal to 1 row and prefilling A2L A from the active loaded A2L when blank. | 3/3 (header height 1, exclusive visibility, prefill when loaded) | Keep `#a2l_compare_panel` hidden on `"a2l"` mode switch → panel stays hidden → RED | US-CMP-05 |
| R-A2L-CMP.13 | When | When an A2L comparison completes, the system shall render the top half-block ECU address-space shift map, populate the symbol picker table, and display Baseline A beside Candidate B attributes for the highlighted symbol. | 3/3 (non-empty map text, picker row count matches result, dual mirror displays A & B values) | Skip updating `#a2l_cmp_mirror_b` in `_render_mirror` → Candidate B mirror stays empty → RED | US-CMP-05 |
| R-A2L-CMP.14 | When | When the operator selects a risk-tier filter chip or types a symbol search query, the system shall narrow the symbol picker to matching rows only and synchronize the dual mirror to the newly highlighted row. | 3/3 (`Breaking`/`Removed`/`Limits` chip narrows picker accurately; search query filters by name) | Ignore `self._filter_key` in `_filtered_rows` → filter chip fails to narrow rows → RED | US-CMP-05 |
| R-A2L-CMP.15 | When | When the operator triggers A2L report export or copies a highlighted A2L diff row, the system shall write Markdown and HTML reports via `artifact_diff_report_service` and route tab-separated row text through the OS clipboard seam. | 3/3 (1 `.md` + 1 `.html` written, status confirms path, copied payload carries `\t`) | Drop `self.post_message(self.CopyRequested(payload))` → clipboard spy receives nothing → RED | US-CMP-05 |
| R-A2L-CMP.16 | If | If an A2L comparison request is refused while a previous valid comparison is displayed, then the system shall report the refusal in `#a2l_cmp_status` without crashing or clearing the panel. | 2/2 (same-file refusal shows `"refused:"` in status; prior table preserved) | Skip `panel.set_status` on refusal → status text stays stale → RED | US-CMP-05 |
| R-A2L-CMP.17 | When | When hostile Rich markup appears in A2L symbol descriptions or names and when the terminal is sized at `80x24` or `120x34`, the system shall render brackets literally (`C-17`), keep non-zero geometry on the picker and dual mirrors at both sizes, and pass `tui_lint` and `tui_audit` with zero findings. | 3/3 (literal markup, positive width/height at `80x24` & `120x34`, `tui_audit 0/0`) | Change `_A2L_COMPARE_NARROW_COLS` to `200` → `120x34` wrongly enters narrow class → RED | US-CMP-05 |
| R-A2L-CMP.18 | While | While `#a2l_compare_panel` is mounted, the system shall keep `a2l_compare.py` free of service or parser imports (`C-7`) and use only `OsClipboardInput` for text entry. | 2/2 (AST check: 0 service imports, 0 stock `Input()` calls) | Import `compare_a2l_files` in `a2l_compare.py` → C-7 purity test fails → RED | US-CMP-05 |
