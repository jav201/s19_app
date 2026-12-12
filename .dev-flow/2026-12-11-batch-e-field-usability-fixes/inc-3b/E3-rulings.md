# E3 Rulings — Batch E Inc 3b (`inc-3b`)

See [`../inc-3/E3-rulings.md`](../inc-3/E3-rulings.md) for the complete E3 review table (`1ab71c29-6ad3-41c9-9b3f-a44946c1e2b9`).

Inc 3b folds:
- `R-E3-1` (BLOCKER #1): Split from Inc 3a so `check_editor.py`, `checks_diff.py`, and `window_help.py` (`3/4` runtime source files) satisfy `test_b97_chips_help.py` cleanly.
- `R-E3-2` (BLOCKER #2): Named supersession in `tests/test_b101_symbol_reads.py:270-306,841,852` (`pick_by_keys(..., expect_reset=True)`) for R-BE.8b `Select.NULL` reset on Check Editor refusal.
- `R-E3-3` (BLOCKER #3): Compact single-row `#check_spec_load_row` (`styles.height = 1; styles.padding = 0`) + `compact=True` `width="1fr"` on `#check_spec_path_input` (zero `styles.tcss` edits, zero overflow, zero blank rows).
- `R-E3-5` (BLOCKER #5): Use `deps.resolve_input_path` in `checks_diff.py` (`test_deps_seam_law.py`).
- `R-E3-6` (BLOCKER #6): Guard `_preview_text()` against `address is None`, `size is None`, and unmounted `mem_map` reads.
- `R-E3-7` (MAJOR #7): Keep verbatim `self.set_status(...)` contracts + C-17 control/newline scrubbing in `refresh_check_results`.
- `R-E3-8` (MAJOR #8): Use `parse_change_document` (real API) in test cases and graph examples.
- `R-E3-9` (MAJOR #9): Full `_spec_symbols` lifecycle (`load_spec`, `_demote_moved_spec_params`, `_prune_spec_bytes`), keeping `_spec_bytes` 3-tuple and `_memory_rows` 4-tuple contracts intact.
- `R-E3-10` (MAJOR #10): Explicit empty-path and directory guards in `on_check_editor_panel_spec_path_load_requested`.
- `R-E3-11` (MINOR #12–13): Compact prompt `"Specs (checks/ · lib/)"`, CRLF preserved on `check_editor.py`, LF on `checks_diff.py` and `window_help.py`, `test_id_registry.py` bump `426 -> 427`.
