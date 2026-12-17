# Rulings, TUI Design 0.8.0 Batch 2, increment 6

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | inc-6/graph.md; inc-6/02-test-cases.md (non-overlapping bottom docking: #a2l_list_buttons and #a2l_curve_desc_buttons dock bottom with margin-bottom: 1 above .modal-keybar dock bottom height: 1) |
| F-2 | E3 | BLOCKER | fixed | inc-6/graph.md; inc-6/02-test-cases.md (explicit :focus rules for #a2l_tags_filters Button.-on:focus, #a2l_list_apply:focus, #a2l_list_cancel:focus, #a2l_curve_desc_close:focus, and zero-shift #a2l_curve_desc_scroll:focus) |
| F-3 | E3 | MAJOR | fixed | inc-6/graph.md; inc-6/02-test-cases.md (explicit borderless 1-row #a2l_list_add + :focus rules, .a2l-list-add-row height: 1, #a2l_list_text/#a2l_list_preview height rules, #a2l_list_similar max-height: 4 overflow-y: auto) |
| F-4 | E3 | MAJOR | fixed | inc-6/graph.md; inc-6/02-test-cases.md (display_text sanitization and horizontal ellipsis clipping on #a2l_curve_desc_dialog .modal-title for C-17 control/bidi/long-name safety) |
| F-5 | E3 | MINOR | fixed | inc-6/graph.md (recorded 66-col 120x34 pane interior math, non-priority scroll bindings, and try/except Exception guards in action_scroll_* handlers) |
