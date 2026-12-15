# Rulings, increment 4

Independent E3 design and security review identified 11 `design-gap` findings (5 BLOCKER, 4 MAJOR, 2 MINOR), all ruled `fixed` and folded into `01-requirements.md` and `graph.md` before build.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py` ArrayBenchSheet._start_inline_edit (`select_on_focus=False` before `focus()`, `prevent(Input.Changed)`), _end_inline_edit; `graph.md` |
| F-2 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py` ArrayBenchSheet.on_mount, _make_input_paste_hook (`_take_paste` on all 4 base inputs), BINDINGS (`ctrl+v`), action_paste_clipboard, on_paste; `01-requirements.md` R-PE-V2.41; `graph.md` |
| F-3 | E3 | BLOCKER | fixed | `s19_app/tui/definition_bench.py` _scalar_paste_def, _decode_hex_paste_cell (lossless canonical value formatting, non-finite FLOAT16/32/64 and unmatched TAB_VERB refusal, strict 2-hex byte / 0x word checks); `01-requirements.md` R-PE-V2.36/.37; `graph.md` |
| F-4 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py` BenchPasteModal.compose (`CappedTextArea` satisfying `R-PASTE.18`); `tests/test_b103_clipboard_core.py` census update; `graph.md` |
| F-5 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py` BenchPasteModal.compose (use `plain`/`name_echo` from `definition_sheet`, zero new `safe_text` importer); `graph.md` |
| F-6 | E3 | MAJOR | fixed | `s19_app/tui/definition_bench.py` _parse_paste_matrix, parse_2d_paste (ASCII printable + `\t\r\n`, strict `"\n"` split, space-separated `0x` words vs `elem_size` bytes, finite `max_delta`, `name_echo` scrubbing); `bench_paste_modal.py` `BENCH_PASTE_MAX_CHARS + 1` clamp; `01-requirements.md` R-PE-V2.41; `graph.md` |
| F-7 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py` ArrayBenchSheet._commit_inline_step, on_array_bench_sheet_bench_apply_requested (fail-closed `parse_operand` pre-check during inline edit); `01-requirements.md` R-PE-V2.38; `graph.md` |
| F-8 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py` ArrayBenchSheet._end_inline_edit, on_descendant_blur, _on_formula_escape (clear input only when `was_inline`), `state.job != "decode"` guard, class-level `_inline_editing=False`; `graph.md` |
| F-9 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py` ArrayBenchSheet._open_paste_modal (`app.screen is self.screen` single-modal guard + snapshot), _on_bulk_paste_dismissed (TOCTOU generation/pages/def/values guard); `01-requirements.md` R-PE-V2.41; `graph.md` |
| F-10 | E3 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py` ArrayBenchSheet.action_tool (`not self._input_has_focus()` and `state.job != "decode"` guard for immediate `i`/`m`); `graph.md` |
| F-11 | E3 | MINOR | fixed | `s19_app/tui/styles.tcss` `bench_paste_modal_styles` (append-only EOF, `#bench_paste_*` IDs, Calm Dark `$tokens` only, `80x24` sizing, 0 hex, 0 `light`); `bench_paste_modal.py` `priority=True` bindings + compact buttons; `bench_sheet.py` `check_action` `has_focus_within`; `graph.md` |
