# Rulings, TUI Design 0.8.0 Batch 2, increment 5

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | inc-5/graph.md; inc-5/02-test-cases.md (scoped vertical map padding compaction strictly to #memory_map_panel.width-narrow preserving 120x24 max_scroll_y and gapless golden) |
| F-2 | E3 | BLOCKER | fixed | inc-5/graph.md; inc-5/02-test-cases.md (explicit margin-top: 0 and .hidden rules on #map_open_hex_button matching -1 row in _inspector_peek_rows via content_region.height) |
| F-3 | E3 | BLOCKER | fixed | inc-5/graph.md; inc-5/02-test-cases.md (skewed 3-region fixture updated to [1024, 512, 512] with [2048, 256, 256] kept as backward-clamp unit test) |
| F-4 | E3 | BLOCKER | fixed | inc-5/graph.md (_compute_proportional_tick_layout exact domain guard ruler_width >= (k-1)*pitch + label_width for k>=2 and k==1 branch) |
| F-5 | E3 | BLOCKER | fixed | inc-5/graph.md (enumerated all 9 standing high/rand -> high/rnd test sites across 3 non-frozen test files) |
| F-6 | E3 | MAJOR | fixed | inc-5/graph.md; inc-5/02-test-cases.md (in-place tick.styles.width mutation when labels match, ruler_width <= 0 guard, width=None fallback reset) |
| F-7 | E3 | MAJOR | fixed | inc-5/graph.md; inc-5/02-test-cases.md (#empty_state_panel.hidden specificity, unfocused+:focus card and CTA rules, event.stop() + defensive getattr dispatch) |
| F-8 | E3 | MINOR | fixed | inc-5/graph.md (import hygiene for _RULER_LABEL_WIDTH and Button, zero edits to __init__.py, zero safe_text in shared.py) |
| F-9 | E5 | MAJOR | fixed | s19_app/tui/screens_directionb/memory_map.py (_apply_auto_selection honors _detail_cleared, _rebuild_rows_for_width preserves _detail_cleared across microbar-gate rebuilds, explicit _reset_detail clears border_title and .map-region-selected) |
| F-10 | E5 | MAJOR | fixed | tests/test_tui_b2_core_inspection.py; inc-5/evidence/run_mutants.py (added assertions killing M3 bubbling, M4 _detail_cleared resize, M5 width=None fallback reset, M9 .empty-cta-project:focus, M10 peek -1 runaway; expanded mutants to 8/8) |
| F-11 | E5 | MINOR | fixed | inc-5/evidence/red-inc5.txt (re-captured clean behavioral RED of all 4 tightened Inc 5 tests against db103bb49 in isolated scratch copy) |
| F-12 | E5 | MINOR | fixed | inc-5/01-requirements.md; inc-5/graph.md; s19_app/tui/screens_directionb/map_parts.py; s19_app/tui/screens_directionb/memory_map.py (synced Code-Wire slice/graph nodes and updated high/rnd comments) |
