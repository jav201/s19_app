# Validation, CI-green increment 3 (shell, navigation and layout fallout)

## Verdict

PASS

## Runs

- Increment suite (613 tests, `suite.json`): green in the E4 stage run that follows the E5 fixes. The E5 stage line runs it again.
- RED before the E5 fixes: `evidence/red-e5-fixes.txt`. It holds 4 failed assertions: R-CHIP-001.23 for EACCES and for EIO, R-CHIP-001.24 and R-CHIP-001.25. The product was unchanged and the new tests were in place. The same 4 pass after the fix.
- Mutant battery, 42 anchors (one per active requirement), run in a scratch copy: `evidence/mutants.txt`, runner `evidence/mutant_runner.py`. Every kill is an assertion failure.
- Law guards on the fixed tree: `evidence/law-guards.txt`. 229 passed and 1 failed. The failure is the safe-text import census, which now counts `open_folder_chip` as well; it belongs to inc-4 R-HYG.7, which was amended to 34 importers. The address-census failure that inc-3 had caused at E4 is fixed.
- Real captures, SVG frames at 120 × 34 from the shipped app, made by `evidence/capture_inc3.py`:
  - `evidence/captures/inc3-1-flow-focused.svg` and `evidence/captures/inc3-2-flow-unfocused.svg`: the reserved focus column in both states.
  - `evidence/captures/inc3-3-folder-no-project-tooltip.svg`: the dimmed folder entry and its tooltip.
  - `evidence/captures/inc3-4-folder-no-project-toast.svg`: the no-project toast.
  - `evidence/captures/inc3-5-folder-patch-common-home.svg`: the common `patches/` home opening without a project.

## Mutant score

42/42 killed.

## Review verdicts

PASS, no open MAJOR. Code and security review, one pass, on commit `25b380ad0`:
- F-12 (MAJOR): a stat error on a window switch ended the app. Fixed test first by R-CHIP-001.23 and R-CHIP-001.24.
- F-13 (MAJOR): chip toasts painted raw control bytes, including an OSC 52 clipboard write. Fixed test first by R-CHIP-001.25.
- F-16 (MINOR): stale docstrings. Fixed.
- F-14 and F-15 (MINOR): to the backlog.

The fixes add a private helper and a scrub call, and change no interface, so there was no re-review.

## Not run

- Windows and macOS openers (`explorer`, `open`) and NTFS junctions: only POSIX symlinks were exercised.
- The effect of the escape payload on a real terminal emulator: the test shows that 0 ESC bytes reach the painted strips, but nothing was written to a real terminal.
- The check-then-open race (E3 F-2): not reproduced. Its worst effect is that another folder opens.
- The two older `Path.exists()` crash routes the reviewer named (`update_project_labels`, the Reports chip's mount): they predate inc-3 and go to the backlog.
- PNG captures in a real terminal: the operator accepted SVG frames for this round.
- The full suite and the CI shards: these run at the batch end.
