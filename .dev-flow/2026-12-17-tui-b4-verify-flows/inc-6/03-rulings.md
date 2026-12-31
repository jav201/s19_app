# Rulings, TUI Design 0.8.0 Batch 4, increment 6

E3 builder: gemini-4-neon

E5 builder: gemini-4-neon

Conductor: gemini-4-neon

E3 reviewer: design-security-gemini (gemini-4-neon)

E3 reviewer: design-security-claude (claude-sonnet-5-5)

E5 reviewer: code-security-gemini (gemini-4-neon)

E5 reviewer: code-security-claude (claude-sonnet-5-5)

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/flow_screens.py` changed docked confirm label to D20 colon form Confirm: #N (c) so test_tc_b97_32 parses Confirm matching window_help.py with 0 edits to window_help.py |
| F-2 | E3 | BLOCKER | fixed | `s19_app/tui/flow_screens.py` and `s19_app/tui/styles.tcss` set BLANK = True and try/except NoMatches on _FxRequiredBar.render() with margin: 0 0 0 1; padding: 0 on #fx_dock_confirm preventing text bleed |
| F-3 | E3 | BLOCKER | fixed | `s19_app/tui/flow_screens.py` added markup=False on #fx_log, scrubbed busy labels through safe_text + Text objects, and used an id-less .flow-busy-line Static reference inside #flow_result VerticalScroll |
| F-4 | E3 | BLOCKER | fixed | `s19_app/tui/app/flow.py`, `s19_app/tui/app/core.py`, and `s19_app/tui/flow_screens.py` switched workers to exclusive=False with explicit single-run and cross-panel guards plus panel-side _run_seq/lanes_version/project_dir stale-completion rejection and CancelledError cleanup |
| F-5 | E3 | MAJOR | fixed | `s19_app/tui/flow_screens.py` set chip_w = len + 3, compact contiguous tracker below 70 cols or >8 blocks (capped at 16 cells), chain-first clipping before optional metadata, and narrow <92c required-banner copy |
| F-6 | E3 | MAJOR | fixed | `s19_app/tui/styles.tcss` added #fx_panel #fx_set_select > SelectCurrent > Static#label { height: 1; text-wrap: nowrap; text-overflow: ellipsis; } preventing multi-row wrapping on long set names |
| F-7 | E3 | MAJOR | fixed | `s19_app/tui/flow_screens.py` guarded _tick_run_busy with is_mounted/_busy_started/_in_flight checks, stopped _busy_timer in on_unmount, painted transient non-bouncing #fx_log copy without mutating self._log, and kept #fx_dock_confirm unconditionally in _run_controls and _enable_runs |
| F-8 | E3 | MAJOR | fixed | `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-6/02-test-cases-inc6.md` and `inc-6/interfaces.md` split R-TB4.24 into focused per-arm tests with worker thread-id proof, stale-discard checks, and full standing worker-await test reconciliation |
| F-9 | E3 | MINOR | fixed | `s19_app/tui/app/flow.py` avoided writing self._last_flow_run on worker exception or stale completion so A2B attribution stays clean across errors and project resets |
| F-10 | E5 | BLOCKER | fixed | `s19_app/tui/app/core.py` imported FlowBuilderPanel and NoMatches, narrowed except NoMatches, ordered panel.is_busy and cross-panel FlowBuilderPanel.is_running checks ahead of project/lane validation, and replaced cancel_stale_run on cross-panel confirm refusal with panel.render_confirm_error so lane.confirmed rolls back cleanly (mutants R-TB4.24/13..14 KILLED) |
| F-11 | E5 | MAJOR | fixed | `s19_app/tui/flow_screens.py`, `s19_app/tui/app/flow.py`, and `s19_app/tui/app/core.py` added _worker_live tracking with mark_worker_done() in worker finally blocks and cancel_stale_run rollback on CancelledError/stale project so mid-run set restore or clear never releases single-run exclusion while the off-thread worker still runs (mutant R-TB4.24/15 KILLED) |
| F-12 | E5 | MAJOR | fixed | `s19_app/tui/flow_screens.py` gated optional block/template/output metadata in _lane_head_text on text.cell_len < avail - 2 so ellipsis truncation never clips the last tracker glyph on long hostile chain names at 80x24 (mutant R-TB4.22/6 KILLED) |
| F-13 | E5 | MAJOR | fixed | `s19_app/tui/flow_screens.py` replaced the >16-block tracker separator with closed-vocabulary U+2500 horizontal dash strictly inside FX_CABLE_GLYPHS union FLOW_CABLE_GLYPHS |
| F-14 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py` and `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-6/evidence/mutant_specs.py` added live hostile SelectCurrent rendering, fail-loud tui_lint plus #fx_panel CSS scoping, live margin-bleed and click/Enter/Space confirm dispatch, done + 6-block + hostile 80x24 painted lane heads, and frozen flow_execution_service.py / 0-new-attrs assertions (33/33 mutants KILLED) |
| F-15 | E5 | MINOR | fixed | `s19_app/tui/flow_screens.py` removed mounted _busy_static and cleared _in_flight in FlowBuilderPanel._end_run_busy (and on_unmount), annotated _FxRequiredBar.render() -> object, and clarified the 0 < w < 88 (<92 terminal) width comment (mutant R-TB4.24/16 KILLED) |
| F-16 | E5 | MINOR | fixed | `tests/test_tui_directionb.py` and `.dev-flow/2026-12-17-tui-b4-verify-flows/inc-6/evidence/suite_runner.py` added await app.workers.wait_for_complete() on test_at_flow_add_blocks_and_run_renders_result and included Execution width arms plus test_tui_directionb flow execution in suite_runner (360 tests PASS) |
| F-17 | E5 | MINOR | deferred | `s19_app/tui/app/core.py` asyncio.to_thread cannot interrupt an active Python thread on CancelledError during worker-group cancel or teardown; _worker_live clears in finally while stale-sequence/lanes_version guards discard any late worker result safely |
