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
