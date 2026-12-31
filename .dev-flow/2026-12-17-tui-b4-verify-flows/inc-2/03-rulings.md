# Rulings, TUI Design 0.8.0 Batch 4, increment 2

E3 builder: gemini-4-neon

E5 builder: gemini-4-neon

Conductor: gemini-4-neon

E3 reviewer: design-security-gemini (gemini-4-neon)

E3 reviewer: design-security-claude (claude-sonnet-5-5)

E5 reviewer: code-security-gemini (gemini-4-neon)

E5 reviewer: code-security-claude (claude-sonnet-5-5)

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/services/change_service.py` publish_external_check_result |
| F-2 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/check_editor.py` action_jump_to_hex |
| F-3 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/check_editor.py` _sync_responsive_regime |
| F-4 | E3 | MAJOR | fixed | `s19_app/tui/styles.tcss` b4_check_editor_responsive_css |
| F-5 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/check_editor.py` action_jump_to_hex |
| F-6 | E3 | MAJOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-2/02-test-cases-inc2.md` R-TB4.5..8 |
| F-7 | E3 | MINOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-2/graph.md` header and contrast note |
| F-8 | E3 | BLOCKER | fixed | `s19_app/tui/services/change_service.py` checks_view_aggregates |
| F-9 | E3 | BLOCKER | fixed | `s19_app/tui/services/change_service.py` checks_view_is_current |
| F-10 | E3 | MAJOR | fixed | `s19_app/tui/services/change_service.py` publish_external_check_result |
| F-11 | E3 | MAJOR | fixed | `s19_app/tui/services/change_service.py` undo and redo |
| F-12 | E3 | MAJOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-2/graph.md` narrow standing test inventory |
| F-13 | E3 | MAJOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-2/graph.md` 80x24 height budget |
| F-14 | E3 | MAJOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-2/02-test-cases-inc2.md` AA ratio and focus arms |
| F-15 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/check_editor.py` action_jump_to_hex ancestor visibility |
| F-16 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py` test_r_tb4_7 live Patch preservation and update_checks_view spy |
| F-17 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py` test_r_tb4_5 exact 91/92 and 107/108 breakpoints |
| F-18 | E5 | BLOCKER | rejected | `s19_app/tui/app/issues_checks.py` deferred to inc-3 per E3-approved 4-file split in 00-increments.md |
| F-19 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py` always-on Batch 4 CSS checks beside local tui_lint |
| F-20 | E5 | MINOR | fixed | `s19_app/tui/services/change_service.py` removed unused _external_check_document and format-before-mutate |
| F-21 | E5 | MINOR | fixed | `s19_app/tui/screens_directionb/check_editor.py` explicit _ghost_text and Select skip plus suite_runner at_b97_24 |
