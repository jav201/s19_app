# Validation Report — Batch E Inc 3b (`US-BE-3b`: `R-BE.8b`, `R-BE.8c`, `R-BE.9`)

- **Base commit:** `cc1e3c9e2`
- **Runtime source files modified (3/4):**
  1. `s19_app/tui/screens_directionb/check_editor.py` (`#check_spec_load_row` with `Spec path` + `#check_spec_path_input` + `Load` + `Refresh`, prompt `"Specs (checks/ · lib/)"`, `SpecPathLoadRequested`/`SpecListRefreshRequested`, `reset_spec_selection()`, `set_spec_path_text()`, C-17 scrubbing in `refresh_check_results`, valid v2.0 JSON tab in `_preview_text()`, full `_spec_symbols` lifecycle)
  2. `s19_app/tui/app/checks_diff.py` (`_load_check_spec_path`, inline `#check_status` refusals + `Select.NULL` dropdown reset, typed path loading via `_resolve_change_input_path` + `deps.resolve_input_path`, `Refresh` handler, `symbol` preservation in `_check_items_to_document`)
  3. `s19_app/tui/window_help.py` (`Spec path`, `Load`, and `Refresh` steps in `WINDOW_HELP_SECTIONS["check_editor"]["steps"]`)
- **Test files:** `tests/test_batch_e_inc3b_check_json_loading.py` (new, 3 tests covering `R-BE.8b/1`, `R-BE.8c/1`, `R-BE.9/1`), `tests/test_b101_symbol_reads.py` (`R-E3-2` named supersession: `pick_by_keys(..., expect_reset=True)`), `tests/test_id_registry.py` (`426 -> 427`).

## Stage Evidence

- **RED (`evidence/red.txt`):** `3 failed` against `cc1e3c9e2`.
- **GREEN (`evidence/green.txt`):** `3 passed in 6.66s`.
- **Regression & Law Guards:** `106 passed` across Check Editor / Spec Keep / Patch Chips / Law Guards (`test_b97_check_editor.py`, `test_b101_check_spec_keep.py`, `test_tui_check_editor.py`, `test_tui_patch_chips.py`, `test_deps_seam_law.py`, `test_id_registry.py`, `test_u2_inc6_static_gates_zero.py`, `test_no_private_tokens.py`, `test_engine_unchanged.py`), `test_tc_b97_32_check_editor_help_names_every_label` PASS, `11/11` `test_b97_width.py` overflow/blank-row/reachability PASS, `test_b101_symbol_reads.py[check-editor]` PASS, `tui_lint --strict`: `0 error(s), 0 warning(s)`, Python 3.11 AST: `OK`, EOLs: pure CRLF (`check_editor.py`, `test_b101_symbol_reads.py`) & pure LF (`checks_diff.py`, `window_help.py`). *(Pre-existing N1 `.db-screen-header` CSS hiding causes `test_b101_shown_widgets.py` and `test_tc_b97_31`/`test_at_b97_14` failures across all screens, unrelated to Inc 3b.)*
- **Semantic Mutants (`evidence/mutants.txt`):** `10/10 KILLED (all rc=1), 0 SURVIVED/ERROR`.
- **Independent E5 Review (`0060f0c3`):** **`PASS` (`0B / 0M / 4m / 8P`)**. Folded minor polish `m1` (`Path(raw)`), `m2` (`reset_spec_selection()` after typed load), and `m4` (`sym.strip() == name`).
