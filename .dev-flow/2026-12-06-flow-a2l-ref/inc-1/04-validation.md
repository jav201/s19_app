# INC 1 — Stage E5 Validation & Closure Report (`2026-12-06-flow-a2l-ref`)

- **Batch:** `2026-12-06-flow-a2l-ref` (Increment 1 — Flow Builder A2L Reference Input, **Variant C** locked by operator 2026-12-06)
- **Product base commit:** `b5ebdb0dbe5cacaee324c62f8387a90d4da3a2e9`
- **Active requirements closed (19):** `R-FB-ADD.17` (canon operationalized) + `R-FB-A2L.1` through `R-FB-A2L.18` (`US-FB-A2L-01`), folded into `REQUIREMENTS.md` (`S16.13`).
- **Source files modified (4 / 4 budget):**
  1. `s19_app/tui/flow_screens.py`
  2. `s19_app/tui/screens.py`
  3. `s19_app/tui/styles.tcss`
  4. `s19_app/tui/window_help.py`
- **Zero edits** to frozen engine modules, `flow_model.py`, `flow_persistence_service.py`, `flow_execution_service.py`, or `s19_app/tui/app/flow.py`.
- **New test suites (2):** `tests/test_fb_a2l_ui.py` (37 unit/UI tests) and `tests/test_fb_a2l_at.py` (3 black-box acceptance tests: `AT-FB-A2L-01`, `AT-FB-A2L-02`, `AT-FB-A2L-03`).
- **Authorized requirement-backed updates to existing test pins (7, documented in `E1-rulings.md` / `E3-review-and-rulings.md`):**
  - `tests/test_b97_flow_builder.py` (`ADD_INPUTS`, `KIND_INPUTS`, `OUR_COLOURS` + `insight_style.RED`)
  - `tests/test_b102_flow_block_edit.py` (2 inputs on `SourceBlock` / `PatchBlock` while keeping unexposed `file_type="hex"` check)
  - `tests/test_window_usage_help.py` (`_PINNED_STEP_COUNTS["flow"]`: `59 -> 61`)
  - `tests/test_b101_help_legend_docs.py` (`_expected_help_defects` flow step count: `59 -> 61`; all `FLOW_STEPS` index pins `1, 5, 12, 17, 18, 19` unchanged)
  - `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES`: `382 -> 384`)
  - `tests/test_b97_width.py` (`allowed_scroll` at `(118, 54)`: `1 -> 2` by named supersession matching `batch-102 Inc 7`, since Variant C's 1-row `#flow_a2l_row` on default kind `LOAD` grows the add form by 1 row; `(220, 60)` stays `0`)

## 1. RED-on-Base Proof (E4)

Executed against clean base checkout (`b5ebdb0d`) on the Linux `s19ci` runner before integrating any implementation (`evidence/e4-red-on-base.txt`):
- `pytest -n 8 -q -p no:cacheprovider tests/test_fb_a2l_ui.py tests/test_fb_a2l_at.py`
- Result: **`40 failed in 24.32s`** (`RED_EXIT=1`, 0 collection errors, 0 skips, 0 accidental passes).

## 2. GREEN Verification (E4 & Post-E5)

Executed on the Linux `s19ci` runner against the integrated tree:
- **10 touched existing suites** (`test_b97_flow_builder.py`, `test_b97_chips_help.py`, `test_flow_builder_render.py`, `test_b101_flow_shown_widgets.py`, `test_b102_flow_block_edit.py`, `test_b102_flow_file_chooser.py`, `test_b97_flow_execution.py`, `test_window_usage_help.py`, `test_b101_help_legend_docs.py`, `test_changes_symbol_entries.py`): **`473 passed, 0 failed`** (`472 passed` on initial pass + `1 passed` after updating the `59 -> 61` flow help step pin in `test_b101_help_legend_docs.py`).
- **New UI + AT + Flow Builder + Suite Hygiene + ID Registry (post-E5 fixes):** **`187 passed, 2 skipped, 0 failed in 162.62s`** (0 QC-TM timing margins under 20%).
- **All 12 repo-wide law guards** (`evidence/e5-law-guards.txt` — `test_deps_seam_law.py`, `test_engine_unchanged.py`, `test_requirements_canon.py`, `test_id_registry.py`, `test_filename_markup_safety.py`, `test_import_census.py`, `test_tui_public_api.py`, `test_no_private_tokens.py`, `test_suite_hygiene.py`, `test_window_usage_help.py`, `test_b101_help_legend_docs.py`, plus `test_tui_directionb.py -k tc031`): **`221 passed, 3 skipped, 1 xfailed` + `3 passed` (`LAW_EXIT=0`)**.
- **Canon fold verification (`REQUIREMENTS.md` S16.13 + `US-FB-A2L-01`):** `tests/test_requirements_canon.py` **`11 passed in 0.39s`**.
- **Remaining 20 flow / help / width / theme / canon suites** (`test_flow_*.py`, `test_tui_flow_*.py`, `test_b97_width.py`, `test_b97_key_bar.py`, `test_docs_canon.py`, `test_id_map.py`, `test_batch91_registry_hygiene.py`, `test_color_policy_round_trip.py`, `test_tui_theme.py`, `test_changes_file_notation_help.py`, `test_b103_inc8_a3_help.py`, `test_b103_inc8_at_help.py`): **`413 passed, 2 skipped, 0 failed`** (after updating `test_b97_width.py` `allowed_scroll` `1 -> 2` at `(118, 54)`, verified `4 passed in 18.13s`).
- **Broad regression sweep (`test_a*`, `test_b100*`, `test_b101*`, `test_b102*`) & `serial_timing` lane:**
  - Chunk 1 (`-n 12`): **`2,508 passed, 178 skipped, 1 xfailed`**; 3 `-n 12` contention timeouts (`test_b100_project_check.py`, `test_b100_save_dialog.py`, `test_alp_inc3_snapshot_parity.py`) all **passed** on serial re-run; `test_b100_focus.py` `[map]` confirmed a pre-existing ~33% timing race on untouched `MemoryMapPanel` via controlled 3× run (`base b5ebdb0d`: 2 passed / 1 failed at `16.58s`; `feat/flow-a2l-ref`: 2 passed / 1 failed at `16.51s`).
  - `serial_timing and not slow`: **`214 passed, 25 skipped`**; 3 untouched A2L/Patch-Editor wall-clock bounds exceeded under host load (`loadavg ~0.95–1.33`: `test_b101_inplace_views.py::test_qc_tm_10b_1`, `test_b103_inc9b_at.py::test_r_pe_bench_94_2`, `test_b103_inc9b_w.py::test_r_pe_bench_100_1` — zero Flow/Edit/Help failures).

## 3. Negative-Control Mutant Battery (`evidence/e4-mutants.txt`)

Executed in throwaway copies of the integrated tree (every anchor validated `count == 1`, `py_compile` checked, sha256 restored):
- **First pass (19 E1 controls):** `18 KILLED, 1 SURVIVED (R-FB-A2L.18), 0 BAD`.
- **Ruled follow-up for `R-FB-A2L.18`:** First-pass `:focus` background mutant survived because Textual's built-in `Input:focus` `background-tint` already differentiates `focused_bg != blurred_bg`; both primary E1 controls from `01-requirements.md` (`R-FB-A2L.18a` help step removed, `R-FB-A2L.18b` `border: none` removed) were **KILLED** (`exit=1`).
- **E5 review ruling verification mutants (6):** `E5-1a` (`[link]+[@click]`), `E5-1b` (`[red]` with `"click"`), `E5-1c` (`[#ff00ff]`), `E5-2` (full-string `clip_tail` dropping `← #1`), `E5-3a` (`_lane_height` ignoring `PatchBlock`), `E5-3b` (`_repaint_lane` skipping `.fx-card-a2l`) — **6/6 KILLED**.
- **Summary:** **19/19 requirements covered by killed mutants; 0 unruled survivors; 0 BAD; 0 timeouts.**

## 4. Post-Implementation Live Textual 8.2.8 Captures (`evidence/captures/`)

Captured directly from the shipped tree (`118×38`, Textual 8.2.8) and programmatically verified for both text and exact Variant C hex colors (`#7dd3fc`, `#b565f3`, `#bbc8e8`, `#fd8383`):
- `evidence/captures/shipped_load_inherit.svg` — LOAD `A2L default` cyan + card `in · a2l default` + PATCH `in · a2l inherit ← #1 firmware.a2l` + stacked `↳ a2l project: firmware.a2l`
- `evidence/captures/shipped_patch_override.svg` — PATCH `A2L override` purple + card `in · a2l override` + clipped `↳ a2l project: cal_override.…`
- `evidence/captures/shipped_missing_a2l_red.svg` — `✗ missing a2l: ghost.a2l` and `✗ missing a2l: absent_ovr.a2l` in bold RED `#fd8383`
- `evidence/captures/shipped_edit_load.svg` — 1-row unclipped `#flow_edit_ref` + cyan `#flow_edit_a2l_ref` + clear hint
- `evidence/captures/shipped_edit_patch.svg` — 1-row unclipped `#flow_edit_ref` + purple `#flow_edit_a2l_ref` + clear hint
- `evidence/captures/shipped_flow_execution.svg` — 3 parallel lanes with CYAN default, LBLUE `a2l ← #1`, PURPLE override, and baseline height unchanged

## 5. Code-Wire E5 Extraction (`evidence/e5-codewire-extract.txt`)

Layered extraction (`batch-97/graph-width.md` + `batch-102/inc-6` + `batch-102/inc-7` + `inc-1/codewire/graph-inc1.md`) over the implemented tree:
- `30 marks`, `28 real calls between marked nodes`. All 18 `graph-inc1.md` nodes matched their implemented functions and call edges with zero missing implementations and zero unexpected callers.
- Benign extractor notes ruled: `_nearest_upstream_source_a2l` return notation (`tuple(...)Optional[]` vs `Optional[Tuple[int, str]]`, identical type) and existing `_repaint_lane` `bool` return type vs graph `None` (no behavior drift).

## 6. Independent E5 Code & Security Review Rulings

Independent read-only `research` subagent audited the full product diff (`b5ebdb0d`), all 10 E3 rulings, security invariants, private-token redaction, `02-test-cases-*.md` coverage marks, and `e4-mutants.txt`:
- **Product & Security verdict:** **0 BLOCKER, 0 MAJOR, 0 security vulnerabilities, 0 private-token hits**.
- **6 findings raised (3 MAJOR test gaps + 3 MINOR) — ALL 6 FIXED AND VERIFIED:**
  - `E5-1` (MAJOR, `tests/test_fb_a2l_ui.py`): Replaced `_assert_no_foreign_spans` with closed palette + `style.link`/`style.meta`/token check (`E5-1a/b/c` **KILLED**).
  - `E5-2` (MAJOR, `tests/test_fb_a2l_ui.py`): Switched `TC-FB-A2L-10` arm 3 to `"very_long_firmware_name.a2l"` at `card_w=21` (`E5-2` **KILLED**).
  - `E5-3` (MAJOR, `tests/test_fb_a2l_ui.py`): Added `heights[1] == base_height + 1` (PATCH-only A2L lane) and resized `(160, 60) -> (54, 60)` across real clipping threshold (`E5-3a/b` **KILLED**).
  - `E5-4` (MINOR, `s19_app/tui/styles.tcss`): Removed redundant `background: $odd-row` on `#flow_panel #flow_a2l_ref` (restoring `#flow_panel Input:focus { background: $rule; }`) and added `margin-right: 1` for parity with `#flow_ref`.
  - `E5-5` (MINOR, `02-test-cases-ui.md`, `02-test-cases-AT.md`): Synced `E3-R1` prose, AT function names, `SourceBlock.file_type` note, and `partial` marks on layer-0-only UI helper rows.
  - `E5-6` (MINOR, `tests/test_fb_a2l_ui.py`, `tests/test_fb_a2l_at.py`): Removed C-56 `..` ID range shorthand from module docstrings.

## 7. Automated Traceability Check (`trace_check.py`)

```text
=== TRACE_INC1 ===
trace_check: 1 US, 19 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, 0 gap(s)
=== TRACE_CANON ===
trace_check: 1 US, 19 active requirements (0 withdrawn), checks run: US, CASE, TEST, SLICE, EVID, CANON, 0 gap(s)
```
