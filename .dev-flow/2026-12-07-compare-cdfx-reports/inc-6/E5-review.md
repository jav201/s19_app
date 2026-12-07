# INC 6 — E5 Independent Code & Security Review Summary

- **Reviewer:** Independent read-only `research` subagent (`ea31826d`)
- **Initial verdict:** CONDITIONAL — 0 BLOCKER, 1 MAJOR (test-only C-17 border_subtitle assertion + missing border-markup mutant), 5 MINOR.
- **Post-fix verdict:** APPROVED — MAJOR + all 5 MINORs fixed and re-verified (`2 passed`, `8/8 KILLED`, `tui_lint 0/0`, `tui_audit 0/0` at `80x24` & `120x34`).

## Findings & Resolutions

1. **MAJOR (test-only) — Vacuous C-17 border-markup assertion & missing plain-`str` border-subtitle mutant:**
   - **Resolution:** Added explicit assertions on `list_pane._border_subtitle` (non-null, literal `[red]evil[@click=app.quit]`, zero `@click` spans) and `#cdfx_imp_table` cell spans in `tests/test_tui_cdfx_import.py`, and added the 8th negative control `R-CDFX.22-raw-border-subtitle` to `inc-6/evidence/mutant_runner.py` (verified **KILLED**).
2. **MINOR-1 — Unguarded `OSError` on path probe before `parse_cdfx_file` (`patch.py:2353-2361`):**
   - **Resolution:** Wrapped relative-path existence probe in `try / except OSError: pass` so >255-char pasted paths fall through to `parse_cdfx_file`'s refusal path.
3. **MINOR-2 — Log-line newline scrubbing on `source_tag` (`patch.py:2604`):**
   - **Resolution:** Collapsed whitespace/newlines via `" ".join(...split())` before passing to `_log_report_event`.
4. **MINOR-3 — Direct row-highlight test (`test_tui_cdfx_import.py`):**
   - **Resolution:** Focused `#cdfx_imp_table` in `ALL` mode and pressed `down` to verify `on_data_table_row_highlighted` updates `#cdfx_imp_preview`.
5. **MINOR-4 & MINOR-5 (`cdfx_import.py`):**
   - **Resolution:** Routed category labels through `safe_text(...)` and collapsed `\t`/`\r`/`\n` in `_format_selected_row_for_copy()`.
