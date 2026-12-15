# Validation, CI-green increment 2 (Patch Editor delta lines, help line, re-pins)

## Verdict

PASS

## Runs

- Increment suite (`suite.json`): 236 tests green in the E4 stage run on `c22b90835`, and again in the reviewer's run at `-n 2`. The 5 tests added by the E5 fixes bring it to 241; the E5 stage line runs it again.
- RED before the E5 fixes: `evidence/red-e5-fixes.txt`. It holds 5 failed assertions, with the product unchanged and the new tests in place:
  - R-PE-BENCH.16.9/2–5: the cursor line for `nan`, `inf`, `1_000` and two Arabic-Indic digits.
  - R-PE-DEF.26/8: the percent part when 100 times the delta overflows.
- After the fix, all 64 tests in `tests/test_ci_green_inc2_g1.py` pass.
- Mutant battery, 37 anchors, run in a scratch copy: `evidence/mutants.txt`, runner `evidence/mutant_runner.py`. Every kill is an assertion failure. After the fixes, the 3 anchors on the changed lines (R-PE-DEF.26, R-PE-DEF.77, R-PE-BENCH.16.9) were run again and their kills are appended to the same transcript. The R-PE-DEF.77 anchor now names the new percent formula.
- Law guards on the fixed tree: `evidence/law-guards.txt`. 229 passed and 1 failed. The failure is the safe-text import census (tc653), which inc-4 R-HYG.7 owns and re-pins to 34 importers. The engine-frozen files are not in the diff.
- Real captures: SVG frames at 120 × 34 from the shipped app on DEFC, made by `evidence/capture_inc2.py`.
  - `evidence/captures/inc2-1-scalar-pending-delta.svg`: `DISPLAY_0001` with the formula 25.5 pending shows `Δ -118 (-62.1% of range)` under the identity.
  - `evidence/captures/inc2-2-curve-cursor-and-summary.svg`: `CURVE_DEF_0002` with point 2 set to 1200 shows `Δ cell [2] 24.7k → 1.20k  -23491`, then `max |Δ| 23.5k · 1 pending`.
  - `evidence/captures/inc2-3-curve-refused-nan.svg`: point 2 set to `nan` shows `Δ cell [2] ✗ refused` (the F-17 fix).

## Mutant score

37/37 killed.

## Review verdicts

PASS, no open MAJOR. Code and security review, one pass, on the inc-2 working tree before `c22b90835`:
- F-17 (MAJOR): the bench cursor line showed a numeric delta for an edit the encoder refuses (`1_000`, other digit scripts), and the not-finite form for `nan` and `inf`. Fixed test first: the line now parses with the encoder's number-text grammar. The Definitions gained the term, and the R-PE-BENCH.16.9 threshold went from 1/1 to 5/5.
- F-19 (MINOR): the percent part dropped when 100 × delta overflows. Fixed test first.
- F-21 (MINOR): two cases test a state the bench never builds. They are now marked partial.
- F-18 (MINOR, about 7 ms per cursor key on a 65,536-element map) and F-20 (MINOR, NaN-to-NaN restage): deferred to the curve-editor batch, which rebuilds this pane.
- Security: no file-derived text reaches `#v2_delta`. The reviewer ran it with escape and markup bytes in enum labels and text rows; the run is pasted in `03-rulings.md`.

The fixes change no interface, so there was no re-review.

## Not run

- The full suite and the CI shards: these run at the batch end.
- A live keypress timing on a 65,536-element map: F-18 was measured on `delta_lines` alone.
- PNG captures in a real terminal: the operator accepted SVG frames for this round.
- Snapshot baselines: these are regenerated in canonical CI only.
- A linter: ruff and pyflakes are not installed in the s19env environment.
