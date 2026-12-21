# Validation, increment 1

## Verdict

PASS

## Runs

Increment suite (27 tests covering `R-PUX1-001` through `R-PUX1-015`) failed RED on base (`27 failed, 0 errors`) in `evidence/red.txt` and passed GREEN (`27 passed`) in `evidence/green.txt`. All 15 negative-control mutants were killed in `evidence/mutants.txt`. Repo law guards (10 passed: `_ENGINE_PATHS` frozen guard, `deps` seam law, `test_tc031_*`) and Patch Editor regression suites (197 passed across 10 modules) passed with 0 errors in `evidence/law_guards.txt`. `tui_lint --strict` passed with 0 errors and 0 warnings across the 4 modified source files. Real Textual SVG captures were recorded and visually inspected at `120x34` and `80x24` in `evidence/patch_inc1_staged_120x34.svg`, `evidence/patch_inc1_staged_80x24.svg`, `evidence/patch_inc1_ledger_120x34.svg`, and `evidence/patch_inc1_ledger_80x24.svg`.

## Mutant score

15/15 killed.

## Review verdicts

PASS, no open BLOCKER or MAJOR finding. Dual-family E5 code and security review (`code-security-gemini` on `gemini-pro` with live probes and `code-security-claude` on `claude-sonnet-4`) reported 0 BLOCKERs, 4 deduplicated MAJOR findings (`F-13`..`F-16`), and 8 MINOR findings (`F-17`..`F-24`). All 4 MAJOR findings (`F-13` design-gap aligning `StagingSheet._row_is_staged` and `R-PUX1-005` via `set_entry_records` with `ChangeService.unstage_span`, plus `F-14`..`F-16` test-fidelity fixes and audited `02-test-cases-G1.md` marks) and 3 MINOR findings (`F-17`..`F-19`) were fixed test-first; the `F-13` interface change passed targeted cross-family re-review (`code-security-claude`, PASS). Five scope-bounded MINOR findings (`F-20`..`F-24`) are deferred to backlog in `03-rulings.md`.

## Not run

Full repository pytest suite (reserved for batch end per `dev-flow`). Live `ModalScreen` and `TextArea` shortcut probes (`R-PUX1-009/4` marked `partial`), C1/DCS/bidi sanitizer probes (`R-PUX1-014/1` marked `partial`), and real >50k-parameter A2L parse end-to-end timing (the 60k-parameter staged-only bisect scan loop itself was benchmarked at about 10 ms). Proprietary production A2L files were not exercised per operator instruction.
