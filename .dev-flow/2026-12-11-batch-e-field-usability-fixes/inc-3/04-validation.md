# Validation Report — Batch E Inc 3a (`US-BE-3a`, `R-BE.8a`)

- **Base commit:** `0df658920`
- **Runtime source files modified (2/4):**
  1. `s19_app/tui/app/reports.py` (`_resolve_change_input_path`, `(OSError, ValueError)` guard in `_resolve_listed_file`)
  2. `s19_app/tui/app/patch.py` (`_patch_editor_load`, `_sync_patch_path_input`, `load_doc` early-return, `dirty_load_requested` inline hint, `on_patch_editor_panel_change_file_selected` silent sync)
- **Test files:** `tests/test_batch_e_inc3a_patch_json_loading.py` (new, 3 tests covering `R-BE.8a/1..3`), `tests/test_id_registry.py` (`425 -> 426`).

## Stage Evidence

- **RED (`evidence/red.txt`):** `3 failed` against `0df658920` (re-captured verbatim against the final test file after E5 M2).
- **GREEN (`evidence/green.txt`):** `3 passed in 7.70s`.
- **Regression & Law Guards:** `102 passed` (`test_b101_document_homes.py`, `test_b101_symbol_reads.py`, `test_deps_seam_law.py`, `test_id_registry.py`, `test_tui_patch_chips.py`, `test_tui_patch_layout.py`, `test_u2_inc6_static_gates_zero.py`, `test_no_private_tokens.py`, `test_engine_unchanged.py`), re-verified `26 passed` post-E5 fix; `tui_lint --strict`: `0 error(s), 0 warning(s)`; Python 3.11 AST: `OK`; EOL: pure LF.
- **Semantic Mutants (`evidence/mutants.txt`):** `10/10 KILLED (all rc=1), 0 SURVIVED/ERROR` (covering resolver bypass, unmatched quote strip, NUL guard, prefixed & bare `S_ISREG`, bare symlink fail-open, bare scan drop, dropdown sync, empty hint clobber, pre-hide control order).
- **Independent E5 Review (`d2753ed4`):** Initial `FAIL (1B / 3M / 4m / 8P)` -> ALL 8 findings resolved and re-verified:
  - `B1`: Looped quote stripping matching `workspace.resolve_input_path` + fail-closed on remaining `"` in workspace home target names.
  - `M1`: Early NUL-byte fail-closed guard in `_resolve_change_input_path` + `(OSError, ValueError)` catch in `_resolve_listed_file`.
  - `M2`: Re-captured genuine `evidence/red.txt` against `0df658920`.
  - `M3`: Added assertions for unmatched/repeated quotes, `S_ISREG` directories (prefixed & bare), control preservation (`#patch_before_after_row`), `#patch_doc_empty_state`, dirty-guard symlink/NUL refusal, bare NUL, and S-4 unresolved spelling.
  - `m1`..`m4`: Empty-after-quote-strip (`'""'`, `'"   "'`) fails closed; removed unused `Select` import; added Windows-safe `_safe_symlink`; expanded `mutants.txt` with `file:line` + description (`10/10 KILLED`).
