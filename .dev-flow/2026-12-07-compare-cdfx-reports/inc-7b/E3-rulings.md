# INC 7b — E3 Design Review Rulings (`c08ae210`)

All E3 findings folded before E4 coding:
1. **BLOCKER 2 (`KeyBar` & `WINDOW_KEYS` / `_FOCUS_TARGETS` freeze):**
   - Do NOT mutate `self._active_screen_key = "reports_hub"` and do NOT modify `WINDOW_KEYS` or `_FOCUS_TARGETS`.
   - `action_open_reports_hub()` hides all `#screen_*` in `SCREEN_CONTAINER_IDS.values()` + `#screen_split_join`, shows `#screen_reports_hub`, calls `_refresh_reports_hub()`, and focuses `#rpt_hub_table`.
   - `action_show_screen()` checks if `#screen_reports_hub` was visible (setting `changed = True` like `#screen_split_join`) and hides it; `action_open_split_join_export()` also hides `#screen_reports_hub`.
   - `on_report_hub_panel_close_requested()` returns via `self.action_show_screen(self._active_screen_key if self._active_screen_key in self.SCREEN_CONTAINER_IDS else "workspace")`.
   - Add `"screen_reports_hub"` to `S19TuiApp._WINDOW_CONTAINER_IDS` in `core.py`.
2. **MAJOR 5 (`_build_report_session_snapshot`):**
   - Use `self._active_project_dir()`, check `ab_panel.has_comparison()` before reading `ab_panel.mem_map_a` / `.mem_map_b`, and guard all widget queries with `try/except` so unmounted calls work safely.
3. **MINORS 2–5:**
   - Mount `Container(ReportHubPanel(), id="screen_reports_hub", classes="db-screen hidden")` in `S19TuiApp.compose()` (`core.py` beside `_compose_screen_split_join()`), keeping Inc 7b at strictly 4/4 source files.
   - Explicit Calm Dark hex tokens (`border-title-color: #91abec`) in `DEFAULT_CSS`, `Text(...)` border titles, `safe_text`, `OsClipboardInput` only, zero service imports (`C-7`), and `_log_report_event(..., ok=...)`.
