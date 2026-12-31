# Rulings, TUI Design 0.8.0 Batch 4, increment 5

E3 builder: gemini-4-neon

E5 builder: gemini-4-neon

Conductor: gemini-4-neon

E3 reviewer: design-security-gemini (gemini-4-neon)

E3 reviewer: design-security-claude (claude-sonnet-5-5)

E5 reviewer: code-security-gemini (gemini-4-neon)

E5 reviewer: code-security-claude (claude-sonnet-5-5)

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/styles.tcss` rooted Flow Builder CSS at #flow_panel and Report narrow CSS at #flow_edit_rpt_zones.rpt-modal-narrow so _stray_flow_selectors stays clean |
| F-2 | E3 | BLOCKER | fixed | `s19_app/tui/flow_screens.py` added KindChip.set_narrow and get_content_width (line_pad 0 when narrow) so all 8 full chip labels fit in 71 <= 77 cols on 1 row at 80x24 |
| F-3 | E3 | BLOCKER | fixed | `s19_app/tui/screens.py` and `s19_app/tui/styles.tcss` budgeted Report narrow modal to 16/17 stacked rows under threshold < 112 cols keeping presets, matrix, title, contract, and Save/Cancel painted at scroll 0 |
| F-4 | E3 | BLOCKER | fixed | `s19_app/tui/flow_screens.py` preserved primary in · label, isolated VALUE row, mode · human, and out · row inside 6-to-7-row compact cards keeping all 5 standing tests green unmodified |
| F-5 | E3 | MAJOR | fixed | `s19_app/tui/flow_screens.py` derived compact_cards (<36), compact_h (<28), and narrow_w (<100) from app.size keeping _layout_key[0..1] intact |
| F-6 | E3 | MAJOR | fixed | `s19_app/tui/flow_screens.py` added FlowPipelineCanvas._is_interactive ancestor/modal/empty guard, focus(scroll_visible=False), :focus-within cue, and no-op delete/enter when unselected |
| F-7 | E3 | MAJOR | fixed | `s19_app/tui/screens.py` bound alt+s with priority=True and top-screen guard in FlowBlockEditScreen.action_save |
| F-8 | E3 | MAJOR | fixed | `s19_app/tui/flow_screens.py` restricted LBLUE #N highlighting to typed A2B_INPUT_FLOW bindings only, enforced cell_len card width clamping, and reconciled OUR_COLOURS with insight_style.RED |
| F-9 | E3 | MAJOR | rejected | `s19_app/tui/flow_screens.py` kept CHECK on CYAN and WRITE-OUT on LBLUE per approved R-TB4.19 and closed Calm Dark palette separating semantic verdict hues from cool structural roles |
| F-10 | E3 | MINOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-5/interfaces.md` corrected RED hex to #fd8383, aligned 20-deg WAITING_HUMAN separation, kept block.kind.upper() title, and added 6-size table |
| F-11 | E5 | MAJOR | fixed | `s19_app/tui/flow_screens.py` delegated _card_lines.row() to cell-aware row_text(Text(...)) and cell-truncated compact A2B a_shown so wide CJK strings stay exact card_w cells across compact and full modes (mutant R-TB4.19/6 KILLED) |
| F-12 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py` added hostile markup and C0/C1/CSI/OSC byte tests across compact cards, annotations, and FlowBlockEditScreen Alt+S refusal confirming literal output and 0 control bytes or forbidden spans |
| F-13 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py` and `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-5/evidence/mutant_specs.py` added matrix-focused Alt+S, matrix_h/painted [x], 120x30 3-zone geometry plus live resize, 220x60 probe, :focus-within border, and direct on_key modal/hidden dispatch (32/32 mutants KILLED) |
| F-14 | E5 | MINOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-5/evidence/suite_runner.py` added test_b97_flow_execution.py and Builder arms of test_b97_width.py (319 passed); tightened test_r_tb4_17 out · prefix, rpt_chip containment, and compact ExternalStep/Report checks |
| F-15 | E5 | MINOR | fixed | `s19_app/tui/flow_screens.py` compacted multi-slot A2B missing annotation to A miss / B miss when slot_w < 11 so both unresolved slots remain visible at card_w=22 (mutant R-TB4.19/7 KILLED) |
| F-16 | E5 | MINOR | fixed | `s19_app/tui/styles.tcss` replaced max-height: 5 with height: auto on #flow_edit_rpt_zones.rpt-modal-narrow #flow_edit_rpt_contract so lines 7-8 remain reachable via container scroll |
| F-17 | E5 | MINOR | rejected | `s19_app/tui/flow_screens.py` compact (<36-row) cards intentionally omit the optional note row (gating/fmt/title) to meet the 6-to-7-row height budget while full cards (>=36 rows) and FlowBlockEditScreen retain full metadata |
