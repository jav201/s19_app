# Postmortem — batch 2026-11-18-a2l-load-performance (E4R) and the batch-103 fix round close

Written 2026-11-20 by the orchestrator (relevo-29). Canonical home: the vault batch folder (artifact_homes.postmortem); this file is local staging for /dev-flow-sync.

## Outcome
- `main` c96c8c33 (2026-11-20): Front B's 33 commits plus one squashed Front A commit; PR #214 merged by the push.
- case_06 loads on the reference laptop: 377–404 s on `main` before → 54–62 s; UI ticks ≤ 100 ms after the FA-TICK units.
- Batch-end suite on the merged tree: 19 failures, one real defect (TC-707, fixed before the push), the rest inherited from `main` or load/path sensitive; six laws 118/118; trace_check 0 gaps.

## What went wrong, with the lesson each one taught
1. **DeepSeek units timed out at 45 min with near-complete work** (five in a row; P-239, P-247), each costing a 20–30 min report-only session. Lesson → rule MD-10: ≤ 3 files per unit and "append to REPORT.md after EACH row" in bold. Observation from FA-REQ2: the worker still wrote REPORT.md only at the end despite the bold rule; it finished in 17 min, so the size cap did the work, not the reporting rule.
2. **The DeepSeek mechanical checker timed out and had checked the frozen diff, not the integrated one** (FA-TICKb, P-247). Lesson → rule MD-11: mechanical checks are orchestrator-scripted on the host; the model judges intent only. Every unit this close (FA-MB, FA-D11c, FA-RTFIX, FA-PRIV, FA-FIX1) used a script with power controls and finished in 3–12 min.
3. **A unit added a test module without bumping TC-607's scanned-file count** (FA-TICK2u, the only real MECH-NO-GO of the night). Lesson → rule HT-15.
4. **A Front B unit changed a pinned count and its check did not run the pin's test** (G7 c579fa46 added a Patch help step, 49 → 50; TC-707 RED from then on). G7's check ran the laws and the unit's own file, not the importers of the changed module (`tests/test_window_usage_help.py` imports `window_help`). PR #214's lean lane stops at ~48 % and never reached the file. Found only by the batch-end suite. Lesson (proposed rule): HT-12's "importers of the changed files" is computed by a grep of imports, never chosen by hand.
5. **Two tests looked like Front B regressions because the triage trees had state folders of different name lengths** (tc_b99_41 ×2 count the absolute temporary path against a 260-character limit). Lesson (proposed rule): a triage that compares trees runs every tree with the same state path.
6. **A watcher reported nothing for an hour**: its `gh run view` ran outside a git checkout and failed silently, so the CI completion was never seen. Lesson: watchers pass the repository explicitly and print every error state, not only success.

## What went well
- Merging Front B into Front A on a temporary branch while PR #214's CI ran, and moving the real branch only after PP-04, kept the handoff order without idle time.
- The reverse trace with Front B's tip as the base (6eccf0cb) isolated Front A's own delta on the merged tree; trace_check went from 17 gaps to 0 in two small units.
- The privacy redaction by placeholder substitution, checked line by line with a negative control on the scanner, turned the long-RED `test_no_private_tokens` GREEN without touching any byte other than the tokens.

## Open (in `s19-PENDING.md`)
C2 snapshot regen on `main`; C3 registry-guard canon row; BL-A1 … BL-A24; P-279 (next increment: A2L definitions on demand + per-project parse cache).
