# Rulings, TUI Design 0.8.0 Batch 4, increment 3

E3 builder: gemini-4-neon

E5 builder: gemini-4-neon

Conductor: gemini-4-neon

E3 reviewer: design-security-gemini (gemini-4-neon)

E3 reviewer: design-security-claude (claude-sonnet-5-5)

E5 reviewer: code-security-gemini (gemini-4-neon)

E5 reviewer: code-security-claude (claude-sonnet-5-5)

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/checks_view.py` GroupedChecksPanel.on_key and CheckRow.on_key j/k Legend collision |
| F-2 | E3 | BLOCKER | fixed | `s19_app/tui/checks_view.py` sync_layout_regime and `s19_app/tui/app/issues_checks.py` _refresh_checks_hex_for_viewport wide settle race |
| F-3 | E3 | MAJOR | fixed | `s19_app/tui/app/issues_checks.py` _update_checks_hex_pane height-bounded context_rows keeping marker visible |
| F-4 | E3 | MAJOR | fixed | `s19_app/tui/styles.tcss` b4_checks_view_responsive_css consolidated classes on checks_columns and peek-open reset |
| F-5 | E3 | MAJOR | fixed | `s19_app/tui/app/issues_checks.py` _update_checks_hex_pane no_wrap crop safety net and adaptive_peek_bytes_per_row type guard |
| F-6 | E3 | MAJOR | fixed | `s19_app/tui/checks_view.py` _valid_address shared 32-bit unsigned int validator and SR2-1 app modal/hidden guards |
| F-7 | E3 | MAJOR | fixed | `s19_app/tui/checks_view.py` sync_layout_regime standalone harness guard and render_groups has_first_row latch |
| F-8 | E3 | MINOR | fixed | `s19_app/tui/checks_view.py` CheckRow.on_key stops focused unaddressed g and CheckRow.on_click deduplicates Selected |
| F-9 | E3 | MINOR | fixed | `s19_app/tui/app/issues_checks.py` _update_checks_hex_pane border_subtitle reset and `s19_app/tui/styles.tcss` focus text-style override |
| F-10 | E3 | MINOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/00-increments.md` aligned adaptive peek thresholds with interfaces.md |
| F-11 | E5 | MAJOR | fixed | `s19_app/tui/checks_view.py` on_resize includes pane_inner_h in _last_layout_sig preventing height-only marker clip |
| F-12 | E5 | MAJOR | fixed | `s19_app/tui/checks_view.py` synchronous _has_rows flag fixes stale 80x24 border_subtitle across async remove_children |
| F-13 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py` test_r_tb4_11 tests i-key no-run suppression and 3-class CSS override at 80x24 compact |
| F-14 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py` test_r_tb4_10 pins first-row address, has_first_row latch, up/down, enter, and pilot.click |
| F-15 | E5 | MINOR | fixed | `s19_app/tui/checks_view.py` headless None checks and deferred _selected_address capture in call_after_refresh |
| F-16 | E5 | MINOR | fixed | `s19_app/tui/app/issues_checks.py` tightened short-pane context_rows budget and capped 32-bit row_bases upper bound |
| F-17 | E5 | MINOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-3/evidence/mutant_specs.py` committed auditable 23-mutant specs and unfiltered line index oracle |
