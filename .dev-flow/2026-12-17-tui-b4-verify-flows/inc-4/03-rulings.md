# Rulings, TUI Design 0.8.0 Batch 4, increment 4

E3 builder: gemini-4-neon

E5 builder: gemini-4-neon

Conductor: gemini-4-neon

E3 reviewer: design-security-gemini (gemini-4-neon)

E3 reviewer: design-security-claude (claude-sonnet-5-5)

E5 reviewer: code-security-gemini (gemini-4-neon)

E5 reviewer: code-security-claude (claude-sonnet-5-5)

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/styles.tcss` widened c1 to 13fr and tightened Reflection row label and Switch padding so refout never clips at 120c |
| F-2 | E3 | BLOCKER | fixed | `s19_app/tui/styles.tcss` targeted .crc-field-switch > .switch--slider and .-on > .switch--slider in Calm Dark tokens |
| F-3 | E3 | BLOCKER | fixed | `s19_app/tui/crc_designer_view.py` added check_action visibility gate and verified press 0 lands focus on CrcDesignerPanel from Workspace and Rail |
| F-4 | E3 | MAJOR | fixed | `s19_app/tui/crc_designer_view.py` shortened Store endianness to Endianness and zeroed bench vertical margins with max-height caps for 120x34 JSON fold |
| F-5 | E3 | MAJOR | fixed | `s19_app/tui/styles.tcss` added width 1fr to .crc-field-input with max-width-only size classes and shortened store_width placeholder to auto |
| F-6 | E3 | MAJOR | fixed | `s19_app/tui/crc_designer_view.py` extended U4 comparator to 4 states (match, img mismatch, partial, unmapped) with 1..8 bound, local mem_map, and <=60c compact 64-bit fit |
| F-7 | E3 | MAJOR | fixed | `s19_app/tui/crc_designer_view.py` hardened _step_preset with prevent(Select.Changed), Select.NULL/expanded guards, and single recompute |
| F-8 | E3 | MAJOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-4/interfaces.md` audited and documented all standing test contracts and reconciliations |
| F-9 | E3 | MINOR | fixed | `s19_app/tui/crc_designer_view.py` tracked _baseline_algo/_baseline_label across seed, preset, load, and save for accurate dirty state |
| F-10 | E3 | MINOR | fixed | `s19_app/tui/crc_designer_view.py` truncated status error text to 80 chars with plain str + CSS classes and resolved _RECOMPUTE_SURFACE_IDS first |
| F-11 | E3 | MINOR | fixed | `s19_app/tui/styles.tcss` raised narrow #crc_coverage_window max-height to 6 and gave all 4 BINDINGS distinct non-empty descriptions |
| F-12 | E5 | MAJOR | fixed | `s19_app/tui/crc_designer_view.py` added _scrub_status_text stripping OSC/CSI/C0/DEL/C1 control sequences and capping length on dirty_base and err_detail with live hostile template test and mutant R-TB4.14/7 |
| F-13 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py` unconditionally asserted 64-bit mismatch and partial line fit within hero width at 80x24 and refusal store-byte absence |
| F-14 | E5 | MAJOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-4/evidence/mutant_specs.py` added abort-refusal leak, mem_map mutation, Input/Switch prevent drop, and modal screen guard mutants (25/25 killed) |
| F-15 | E5 | MINOR | fixed | `tests/test_tui_b4_verify_flows.py` added template load badge sync and direct refout toggle coverage in test_r_tb4_14 and post-debounce single-recompute + hidden status checks in test_r_tb4_15 |
| F-16 | E5 | MINOR | fixed | `s19_app/tui/crc_designer_view.py` and `s19_app/tui/styles.tcss` preserved canonical Store endianness label on 1 row via #crc_serialization_fields .crc-field-label width 17 to keep window_help/help_copy_i14 doc sync intact |
| F-17 | E5 | MINOR | deferred | `tests/test_tui_b4_verify_flows.py` optional standalone unit test for _scrub_status_text C1/err_detail bytes and explicit 0-width edge note deferred to backlog |
