# INC 4 — E5 Independent Code & Security Review Summary

- **Reviewer:** Independent read-only `research` subagent (`9beec538`)
- **Initial verdict:** 0 BLOCKER, 1 MAJOR (test-oracle gaps), 4 MINOR
- **Post-fix verdict:** APPROVED — all MAJOR findings and 2 quick MINOR findings resolved and re-verified (`6 passed`, `8/8 KILLED`, `tui_lint 0/0`, `tui_audit 0/0`).

## Findings & Resolutions

1. **MAJOR — Test-oracle gaps (`R-A2L-CMP.12` prefill & `R-A2L-CMP.17` hostile symbol name; plus negative-control `R-A2L-CMP.13-skip-mirror-b` initially survived):**
   - **Resolution:** Updated `tests/test_tui_a2l_compare.py` to:
     - Set `app.current_a2l_path = V161_A2L` prior to clicking `#diff_mode_a2l` and assert `#a2l_cmp_path_a.value == str(V161_A2L)` (`R-A2L-CMP.12`).
     - Assert `"Select a symbol" not in init_mirror_a/b` and `"CURVE.STD_AXIS"` present in both `search_mirrors[0]` and `search_mirrors[1]` (`R-A2L-CMP.13` — killed `R-A2L-CMP.13-skip-mirror-b`).
     - Test hostile symbol name `[red]H[@click=app.quit]` directly in `_MINIMAL_A2L_TEMPLATE` and assert literal rendering with zero `@click` spans across the DataTable symbol cell (`row_cells[2]`) and both dual mirrors (`R-A2L-CMP.17`).
   - Fixed mutant anchor in `inc-4/evidence/mutant_runner.py` (`from ..os_clipboard_input import OsClipboardInput`).
2. **MINOR — Unsanitized `extra_key[:8]` label (`s19_app/tui/screens_directionb/a2l_compare.py:990`):**
   - **Resolution:** Wrapped with `safe_text(extra_key).plain[:8]` so unknown attribute keys cannot carry control/BiDi characters.
3. **MINOR — Dead CSS selector `#a2l_compare_placeholder` (`s19_app/tui/styles.tcss:4237-4243`):**
   - **Resolution:** Removed unused CSS rule after `#a2l_compare_placeholder` was replaced by `A2lComparePanel()`.
4. **MINOR (deferred/accepted) — Truncation / map bucket edge details:** Non-blocking; documented for future polish.
