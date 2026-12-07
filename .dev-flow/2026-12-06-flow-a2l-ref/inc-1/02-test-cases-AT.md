# INC 1 — Flow Builder A2L Reference Input (Variant C): acceptance test cases (E2, AT tester)

Author: AT tester (E2). Black-box: every case drives the real app (`S19TuiApp` under Textual's pilot) through the shipped surface (Flow Builder `8`, Edit Block modal, Flow Execution `]`, Browse chooser) with committed `examples/` / funnel fixtures; no product module of Inc 1 is imported directly. Expected values are never retyped: refs, patched bytes, and refusal wording are computed from the committed fixtures and the requirement/interfaces copy. An AT asserts the operator-visible outcome only; the unit/UI cases of `02-test-cases-ui.md` are not repeated here.

Files: `tests/test_fb_a2l_at.py` — `test_at_fb_a2l_01_…`, `test_at_fb_a2l_02_…`, `test_at_fb_a2l_03_…` (exact `test_b<NN>_…` file name assigned at E3). Each AT function's docstring names its own `AT-FB-A2L-0<n>` id and every requirement id in its "Verified by" row below, **literally and one id at a time** (`R-FB-A2L.10`, not `R-FB-A2L.10–.17`), so `trace_check.py` resolves the TEST check for those requirements; the requirements kept at unit level are resolved by the ids cited in `02-test-cases-ui.md`'s test file.

## Acceptance tests

| AT | Chain (one node each) | Node |
|---|---|---|
| AT-FB-A2L-01 | Flow Builder `8` → select LOAD → Browse `firmware.a2l` (A2L default) + image → Add (input clears, card `in · a2l default` cyan + `↳ a2l project:`) → Add PATCH (no A2L, card `in · a2l inherit ← #1`) → Edit Block PATCH → Browse `cal_override.a2l` (A2L override, Save) → Edit Block PATCH → clear to blank → Save (`a2l_ref` removed) → add WRITE-OUT + funnel `VAL=5A` → Save flow → Run → verified patched S19 bytes | `test_at_fb_a2l_01_full_symbol_funnel_flow_end_to_end` |
| AT-FB-A2L-02 | Flow Execution `]` import 3 lanes (`lane_inherit`, `lane_override`, `lane_baseline`) → read-only colored badges (cyan default / purple override / light-blue `a2l ← #1`), lane heights `base + 1` on A2L lanes and unchanged on baseline, parallel execution with unclipped status rows and verified patched S19 bytes | `test_at_fb_a2l_02_flow_execution_parallel_lanes_with_a2l` |
| AT-FB-A2L-03 | Hostile A2L end-to-end: add form NUL (`"bad\x00.a2l"`) → `Add refused: [FLOW-UNSAFE-REF] …`; Edit Block NUL / `../escape.a2l` / `C:drive.a2l` → modal stays open, chain unchanged; missing explicit `a2l_ref` → bold RED `#fd8383` `✗ missing a2l:`; `HOSTILE_CONTENT + HOSTILE_C1` in `a2l_ref` → literal rendering across Flow Builder, Edit Block, and Flow Execution (0 `MarkupError`, 0 foreign spans, 0 control chars) | `test_at_fb_a2l_03_hostile_a2l_inputs_across_all_surfaces` |

## Cases (requirement → AT)

| Requirement | Verified by | How (operator-visible outcome) |
|---|---|---|
| R-FB-ADD.17 | AT-FB-A2L-01 | `#flow_a2l_row` / `#flow_a2l_ref` present for LOAD and PATCH in the add form (hidden kinds stay unit) |
| R-FB-A2L.1 | AT-FB-A2L-01 | LOAD add row labeled `A2L default` in cyan |
| R-FB-A2L.2 | AT-FB-A2L-01 | PATCH add/Edit row labeled `A2L override` in purple |
| R-FB-A2L.3 | AT-FB-A2L-01 | added LOAD stores the trimmed browsed ref |
| R-FB-A2L.4 | unit only | blank add → `None` (blank-add form path; clear-on-Edit is R-FB-A2L.14) |
| R-FB-A2L.5 | AT-FB-A2L-01 | `#flow_a2l_ref` empty right after Add |
| R-FB-A2L.6 | AT-FB-A2L-03 | add-form NUL → exact `Add refused` notice, chain unchanged, NUL never echoed |
| R-FB-A2L.7 | AT-FB-A2L-01 | Browse chooser opens and writes the picked ref into the add form / Edit modal input |
| R-FB-A2L.8 | AT-FB-A2L-01 | LOAD card paints `in · a2l default` + ref in cyan |
| R-FB-A2L.9 | AT-FB-A2L-01 | PATCH card paints `in · a2l override` + ref in purple after Edit |
| R-FB-A2L.10 | AT-FB-A2L-01, AT-FB-A2L-02 | PATCH without own A2L shows `in · a2l inherit ← #1` (card) and `a2l ← #<n>` (execution) |
| R-FB-A2L.11 | AT-FB-A2L-01 | stacked per-ref origin lines (`↳ a2l project:`) on LOAD and PATCH cards |
| R-FB-A2L.12 | AT-FB-A2L-03 | `✗ missing a2l: <ref>` bold `#fd8383` on LOAD and PATCH cards |
| R-FB-A2L.13 | AT-FB-A2L-01 | Edit Block prefill + Save of `cal_override.a2l` on PATCH (plus `SourceBlock.file_type` preservation in `TC-FB-A2L-13`) |
| R-FB-A2L.14 | AT-FB-A2L-01 | Edit Block clear → saved block has no `a2l_ref` |
| R-FB-A2L.15 | AT-FB-A2L-03 | Edit Block NUL / escape / drive-relative → modal stays open, chain unchanged |
| R-FB-A2L.16 | AT-FB-A2L-02 | read-only colored badges + lane height growth across 3 lanes, baseline unchanged |
| R-FB-A2L.17 | AT-FB-A2L-03 | hostile `a2l_ref` renders literally on all 3 surfaces |
| R-FB-A2L.18 | unit only | `WINDOW_HELP_SECTIONS["flow"]` copy + 1-row edit inputs (help window + geometry) |

## Negative controls (per file)

- `AT-FB-A2L-03` is the control of `AT-FB-A2L-01`'s readers: the same chain/refusal/markup readers run after hostile input must report "unchanged chain, refusal painted, zero foreign spans". A reader that always reports "added" fails AT-03; one that always reports "refused" fails AT-01.
- The `pn_no_a2l` lane of `AT-FB-A2L-02` is the regression control: a badge reader that finds a badge anywhere fails on the baseline lane; a height reader that always adds `+1` fails the baseline height assertion.
- Each AT asserts the before-the-trigger pre-state (block count, lane heights, absence of A2L rows) so a fixture already showing the result cannot pass.

## Uncovered by the ATs (named)

- R-FB-A2L.4 (blank add → `None`), R-FB-A2L.11 (stacked origin lines), R-FB-A2L.12 (missing bold-red), R-FB-A2L.18 (help copy + 1-row geometry): the unit/UI group's, per `02-test-cases-ui.md`.
- R-FB-ADD.17 hidden-kind visibility (CHECK/CRC/WRITE-OUT/A2B-DIFF/EXT-STEP): the unit/UI group's.

No other active requirement is AT-uncovered: `R-FB-ADD.17` and `R-FB-A2L.1`–`.3`, `.5`–`.10`, `.13`–`.17` each have at least one AT arm (`.4`, `.11`, `.12`, `.18` are unit-only by ruling, and the AT rows still name them so the trace stays closed).
