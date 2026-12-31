# Rulings, TUI Design 0.8.0 Batch 4, increment 1

E3 builder: gemini-4-neon

E5 builder: gemini-4-neon

Conductor: gemini-4-neon

E3 reviewer: design-security-gemini (gemini-4-neon)

E3 reviewer: design-security-claude (claude-sonnet-5-5)

E5 reviewer: code-security-gemini (gemini-4-neon)

E5 reviewer: code-security-claude (claude-sonnet-5-5)

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `inc-1/graph.md` (documented reconciliation of standing `tests/test_b101_inplace_views.py:1478-1483` for newly focusable `_ChipRow` stops after `#sje_table` while preserving the `R-SEG-PREV.22` non-table focus discriminator) |
| F-2 | E3 | BLOCKER | fixed | `inc-1/graph.md`, `inc-1/interfaces.md`, `inc-1/02-test-cases-inc1.md` (required `_ChipRow.on_key` and `_ChipRow.on_click` to return immediately without running actions or stopping/preventing events when ancestor `SplitJoinWindow` is missing or `.hidden` per `SR2-1`/`R-SEG-OPEN.7`, and to call `event.stop()` + `event.prevent_default()` on visible `Enter`/`Space`) |
| F-3 | E3 | BLOCKER | fixed | `inc-1/graph.md`, `inc-1/interfaces.md`, `inc-1/02-test-cases-inc1.md` (sized `gantt_text` `label_w = 24 if width >= 56 else (22 if width >= 48 else max(4, min(16, width // 2 - 2)))`, computed uniform `size_w`, preserved verbatim empty-file text at `width >= 48` and compact `"∅ empty (0 B)"` below 48, guarded `span_lo`/`span_hi` and `delta > 0`, collapsed interior blocks when `len(projected) > band_w`, and clamped `nothing_selected`) |
| F-4 | E3 | MAJOR | fixed | `inc-1/graph.md`, `inc-1/interfaces.md`, `inc-1/02-test-cases-inc1.md` (tightened compact `_chips_tabs` to `"[t] a2l(n) ranges(n) manual(n) [a]ll [n]one"` fitting 49-col `#sje_tabs` unclipped even with 2-digit counts, and matched exact `"[a]ll"`/`"[n]one"` `click_zones` + `"[p]"` `tail_zone` on `self.render().plain` at `event.x - self.gutter.left`) |
| F-5 | E3 | MAJOR | fixed | `inc-1/graph.md` (cleaned `segment_split_view.py:16-17` docstring to constant names for 0 raw hexes, and specified exact `tests/test_tui_patch_json.py` hue census update: swap `#46557a -> #6b7fa8` in `_CLAIMED_HUES`, add `#8b94a8` to `_EXCLUDED_LITERALS`, keep `#6b7280`) |
| F-6 | E3 | MINOR | fixed | `inc-1/graph.md`, `inc-1/interfaces.md` (guarded `ruler_text` `drew_mid` with `rpos > mpos + len(mid) + 1` for >32-bit addresses, called `self._apply_regime()` in `refresh_window()`, scheduled `call_after_refresh(self._sync)` on regime flip in `on_resize()`, and required C-17-safe `Text.append()` narrow summary clamped to `<= content_size.width or 26`) |
| F-7 | E3 | MINOR | fixed | `inc-1/02-test-cases-inc1.md`, `inc-1/interfaces.md` (fixed `"non-monotonic"` -> `"strictly increasing (monotonic)"` typo and clarified `PATCH_TEAL` scope in `interfaces.md`) |
| F-8 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py`, `inc-1/evidence/run_mutants.py` (added empty-file `48`/`50`/`8`, `join=concat`, and multi-island collapse oracles in `test_r_tb4_2`, primary-click, `120x34` non-compact hints, hidden `on_click`, and visible `Space` flag assertions in `test_r_tb4_3`, `80x24 -> 120x34` resize expansion check in `test_r_tb4_4`, and 4 new killing mutants `R-TB4.2/4`, `R-TB4.3/4..5`, `R-TB4.4/5` -> 18 mutants total) |
| F-9 | E5 | MAJOR | fixed | `s19_app/tui/segment_split_view.py`, `tests/test_tui_b4_verify_flows.py` (tightened non-compact `_chips_tabs` spacing so 2-digit `99/99/99` counts fit `<= 58` cols without clipping `[n]one`, raised `compact = left_w < 60`, and added regression assertion in `test_r_tb4_3`) |
| F-10 | E5 | MINOR | fixed | `s19_app/tui/segment_split_view.py`, `tests/test_tui_b4_verify_flows.py` (lowered `gantt_text` `label_w` floor to `4` and clamped pathological `width < 14` via `_fit_lines(text, width)`, verified at `width=8`) |
| F-11 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py` (made local `tui_lint.py --strict` assertion fail-loud with `-B` and `cwd=REPO_ROOT` outside CI per cross-family Claude audit F-1) |
| F-12 | E5 | MAJOR | fixed | `tests/test_tui_b4_verify_flows.py` (exercised real Pilot `space` dispatch on focused `#sje_mode` asserting `_mode` flips and `_sel` stays unchanged against `Binding("space", "toggle_row")` plus real Pilot `enter` on `#sje_tabs` per cross-family Claude audit F-2) |
| F-13 | E3 | MINOR | fixed | `inc-1/graph.md`, `inc-1/01-requirements.md` (reconciled `label_w` floor `4` and `compact = left_w < 60` in graph and recorded explicit `E1-5` no-outside-input waiver for pure in-memory `R-TB4.2` preview projection per cross-family Claude audit F-9/F-10) |
| F-14 | E5 | MINOR | deferred | `s19_app/tui/segment_split_view.py`, `s19_app/tui/styles.tcss`, `tests/test_tui_b4_verify_flows.py` (non-blocking minor polish notes F-3..F-8 and F-11..F-14 from cross-family Claude audit deferred out of Batch 4 inc-1 scope with 0 product defects) |
