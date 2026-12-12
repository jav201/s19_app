# Increment plan

Commission (operator, 2026-12-12): "check if the main branch is up to date … prepare a complete hardening of the tool". Approved order: CI green → CDFX fixes → curve editor. This batch is the CI-green step only.

Facts at E0 (evidence under `evidence/`, redaction rule in `evidence/REDACTION.txt`):
- `tui-ci` on `main` has not passed since 2026-10-03 (`c6b57ab9a`). Last push run on `7d75a4588`: full suite timed out at 220 min at 91 % with 115 failures; heavy lane 6 failures; snapshot lane 2 stale cells (`patch-comfortable-80x24`, `patch-comfortable-120x30`).
- 100 of the 115 fail locally on Python 3.11 (`evidence/e0-deterministic-failures.txt`); 15 pass locally (CI-only).
- Merge-point bisect (`evidence/e0-bisect-*.txt`): 83 first fail at `7461db7fa` (Patch Editor V2 + Navigation N1), 11 after the Dec 11 U1/hygiene/U2 merges, 2 at `62661e616` (CDFX export), 3 at Batch E, 1 already at `7915bb33f`.
- `aa0c4537b`, `c55c1b2e2`, `a2188388c`, `1bf31946b` do not import on Python 3.11 (PEP 701 f-strings; fixed by `5d676e297`).
- The snapshot drift on `patch-comfortable-80x24/120x30` is intended: `fa253a833` made `#v2_right_pane` a `VerticalScroll` per R-BE.7b, adding a 2-column scrollbar (peer session render diff, b9b4e7752 vs 7d75a4588); regenerating those cells in canonical CI is justified.
- CI worker time is about 855 min over 4 workers for 91 % of the suite: the suite outgrew the 220-min step limit.

Rule for every failing test (applied per test id in E1): (a) product regression → fix the product, test unchanged; (b) the test pins a design a later approved requirement replaced → update the test and cite that requirement; (c) environment or timing dependence → make the test independent of it. A project-wide law guard is never weakened.

| Increment | Stories | Scope | Order | Shared interfaces |
|---|---|---|---|---|
| inc-1 | US-1, US-2 | CI gate: split the full suite into shards that fit the step limit, add a Python 3.11 import/compile check to the PR lane, regenerate the 2 stale snapshot cells in canonical CI, commit the rescued `2026-11-18-a2l-load-performance/05-postmortem.md` | 1 | `.github/workflows/tui-ci.yml` job layout (inc-5 adds to it) |
| inc-2 | US-3, US-4 | Patch Editor sheet/bench fallout of `7461db7fa` and later: `test_b103_inc8*`, `test_b103_inc9*`, `test_b97_patch_editor`, `test_b103_inc7_mu_survivors`, `test_b103_clipboard_core` (about 35 ids) | 2 | none |
| inc-3 | US-3, US-5 | Shell, navigation and layout fallout: chips/help, widths, Memory Map, tag table, legend, A2L detail, Flow Builder/Execution, Diff (about 55 ids) | 3 | `tests/support/` helpers shared with inc-2 (locators only) |
| inc-4 | US-3 | Project-wide law guards and censuses: import census, safe-text census, copy/quit opener, text-box class laws, shown-widget laws (about 8 ids) — product brought into line, guards never weakened | 4 | none |
| inc-5 | US-2 | CI-only failures: 15 full-lane ids, 6 heavy-lane timing ids and the 9 serial-lane (lane 2) failures seen before and after Batch E (`test_r033_key_latency` x4, TC-B100-30 load bound, two Staging Sheet idle-look waits, one style-colour assert), tests whose result depends on the temp-path length, and the `clipboard-windows.yml` 45-min step limit that timed out at `7d75a4588` | 5 | `.github/workflows/tui-ci.yml` (after inc-1) |

## User stories

**US-1.** As an operator, I want every push to `main` to end with a CI verdict inside the time limits, so that a red run means a defect and not a timeout.

**US-2.** As an operator, I want CI to catch code that does not run on the supported Python before merge, and to give the same verdict on any machine, so that agent batches cannot merge a broken tree unnoticed.

**US-3.** As an operator, I want every test failing on `main` resolved as a product fix or a test updated to an approved requirement, so that the suite is a trustworthy gate for the CDFX and curve-editor batches that follow.

**US-4.** As an operator, I want to see how far a staged or typed value moves from the current one, so that I catch a wrong edit before I stage or apply it.

**US-5.** As an operator, I want the top menu's folder and help entries to do what the window-header chips did, and the panel focus cue to leave the cards where they are, so that the top-menu design loses no chip, help or focus behaviour.
