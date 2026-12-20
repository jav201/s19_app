# Validation, increment 4

## Verdict

PASS

## Runs

Increment suite (32 pytest items across 30 test functions covering `R-PUX4-001` through `R-PUX4-012` plus E5 hardening cases `F-17` through `F-24`) failed RED on the clean archived base commit `9a111dfa0` (`28 failed, 0 passed, 0 errors` for the initial blind suite in `evidence/red.txt`, plus `7/7` RED observed on the E5 hardening tests before source edits) and passed GREEN (`32 passed`) on the final tree in `evidence/green.txt`. All 12 negative-control mutants were killed in one clean post-fix full battery in `evidence/mutants.txt` (with earlier passes preserved in `evidence/mutants-pass1.txt` and `evidence/mutants-pass2.txt`). Core repo law guards and clipboard census (`79 passed`: `_ENGINE_PATHS` frozen guard, `deps` seam law, `test_changes_schema.py`, `test_flow_funnel_b96.py`, `OS_CLIPBOARD_BOXES = 74`, and `test_b103_inc8b_at.py` `n1_tab_order`) plus Patch Editor and Flow Builder regression suites (`238 passed`: `test_b97_flow_builder.py` including `TC-B97-19`, `test_tui_patch_card.py`, `test_tui_patch_chips.py`, `test_b103_inc8_p_layout.py`, `inc-1`, `inc-2`, `inc-3`, and `inc-4`) all passed with 0 errors in `evidence/law_guards.txt`. `tui_lint --strict` passed with 0 errors and 0 warnings across `s19_app/tui/screens_directionb/patch_editor/panel.py` and `s19_app/tui/flow_screens.py`. Real Textual SVG captures were recorded, geometry-audited (0 errors, `max_scroll_y` equal to 0, `max_scroll_x` equal to 0, 0 Button widgets inside `#patch_funnel_pane`), and visually inspected at `120x34` and `80x24` in `evidence/patch_inc4_funnel_120x34.svg`, `evidence/patch_inc4_funnel_80x24.svg`, `evidence/flow_inc4_vars_120x34.svg`, and `evidence/flow_inc4_vars_80x24.svg`.

## Mutant score

12/12 killed.

## Review verdicts

PASS, no open BLOCKER or MAJOR finding. Dual-family E5 code and security review (`code-security-gemini` on `gemini-pro` and `code-security-claude` on `claude-sonnet-4`) reported 0 BLOCKERs; combined with the live `TC-B97-19` Spanish-stopword law-guard catch, findings deduplicate to 6 MAJOR (`F-17` through `F-22`) and 3 MINOR (`F-23` through `F-25`). All 6 MAJOR findings (prior symbol-fault retention and `CHG-FUNNEL-STALE-META` cleanup, non-int/bool A2L tag drift guards, per-bound-entry round-trip probing preserving unbound literal strings, `table.prevent(DataTable.RowHighlighted)` preventing async row-greater-than-zero draft wipe, `ChangeDocument.concrete_entries()` and `rows()` excluding unresolved bare placeholders from byte projections, and renaming `"Del var"` to `"Drop var"`) plus `F-23` and `F-24` MINOR hardening (`O_NONBLOCK`, 64-ref and 8 MiB aggregate Detect caps, `(st_dev, st_ino)` deduplication with shared `CheckBlock` notice, mixed defaulted-plus-bare ambiguity, non-clobbering prefill, wide 1-cell button margin, bool-safe `request_seq`, orphan stale-meta warning, sanitized fallback error, and cleared-binding/text-symbol notices) were fixed test-first strictly within the operator-approved 6 source files. The final remediation diff passed targeted cross-family re-review (`code-security-claude`, PASS, 0 remaining BLOCKER or MAJOR). Two scope-bounded MINOR items (`F-25`: async thread worker for Detect and 150 ms keystroke debounce) are deferred to backlog in `03-rulings.md`.

## Not run

Full repository pytest suite and batch-end `dev-flow` `END` check (reserved for batch-end reconciliation per `dev-flow`, where the intentionally superseded legacy tests from `inc-1` through `inc-3` — `test_window_usage_help.py` `Alt+G`, `inc-2` mock/paste-drawer assertions, and `inc-3` `test_patch_v2_workbench.py` `Alt+R` detached-focus assertions — will be reconciled). Proprietary production A2L files were not exercised per operator instruction.
