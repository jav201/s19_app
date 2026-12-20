# Validation, increment 2

## Verdict

PASS

## Runs

Increment suite (23 tests across 22 test functions covering `R-PUX2-001` through `R-PUX2-012`) failed RED on base (`23 failed, 0 errors`) in `evidence/red.txt` and passed GREEN (`23 passed`) in `evidence/green.txt`. All 12 negative-control mutants were killed in `evidence/mutants.txt` (including the `R-PUX2-002` rerun after adding raw `add_entry` coverage for `DocumentMixin._show_document`). Repo law guards (10 passed: `_ENGINE_PATHS` frozen guard, `deps` seam law, `test_tc031_*`) and Patch Editor plus `inc-1` regression suites (72 passed across 5 modules) passed with 0 errors in `evidence/law_guards.txt`. `tui_lint --strict` passed with 0 errors and 0 warnings across the 4 modified source files (`change_service.py`, `document.py`, `panel.py`, `app/patch.py`). Real Textual SVG captures were recorded, geometry-audited (0 errors), and visually inspected at `120x34` and `80x24` in `evidence/patch_inc2_json_live_120x34.svg`, `evidence/patch_inc2_json_live_80x24.svg`, `evidence/patch_inc2_paste_open_120x34.svg`, and `evidence/patch_inc2_paste_open_80x24.svg`.

## Mutant score

12/12 killed.

## Review verdicts

PASS, no open BLOCKER or MAJOR finding. Dual-family E5 code and security review (`code-security-gemini` on `gemini-pro` with live probes and `code-security-claude` on `claude-sonnet-4`) reported 0 BLOCKERs, 3 deduplicated MAJOR findings (`F-11`..`F-13`), and 6 deduplicated MINOR findings (`F-14`..`F-19`). All 3 MAJOR findings (`F-11` containment-aware verdict distinguishing all-in-image green, outside-image yellow caution with ASCII `!` per `TUI-GLYPH-01`, and no-image unchecked plus clean `parse_paste` resetting verdict to unvalidated; `F-12` unconditional verdict reset in `_patch_refresh_tail` clearing stale green and red verdicts across equal-payload `Edit JSON` confirm and Undo/Redo; `F-13` full 7-bit and 8-bit ECMA-48 sanitizer hardening and `panel.py` deduplication) plus 3 MINOR findings (`F-14`..`F-16`) were fixed test-first; the `F-11` design-gap and `F-12`..`F-16` fix diff passed targeted cross-family re-review (`code-security-claude`, PASS, 0 new BLOCKER or MAJOR findings, 100k-char adversarial ReDoS probe at most 10 ms). Three scope-bounded MINOR findings (`F-17`..`F-19`) are deferred to backlog in `03-rulings.md`.

## Not run

Full repository pytest suite (reserved for batch end per `dev-flow`, where superseded legacy `DUMMY_CHANGESET_TEXT` and file-backed `Edit JSON` disable assertions will be reconciled). End-to-end raw unescaped ANSI/C1/OSC/DCS propagation through parser diagnostics in `changes/io.py` (`R-PUX2-012/1` and `R-PUX2-012/2` marked `partial` because `changes/io.py` formats untrusted symbols with `repr()`, while raw unescaped inputs are tested directly via `panel.set_json_verdict`, `app._sanitize_status_token`, and seeded `ValidationIssue` objects). Proprietary production A2L files were not exercised per operator instruction.
