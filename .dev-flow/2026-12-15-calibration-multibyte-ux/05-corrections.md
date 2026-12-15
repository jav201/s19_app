# Corrections, Calibration Multi-Byte Input UX Overhaul (Track 3 batch end)

## Summary

All five increments (`inc-1` through `inc-5`) completed E1–E5 with zero deferred BLOCKER or MAJOR findings, 100% mutant kill rate across all 32 requirements (`R-PE-V2.15` through `R-PE-V2.46`), zero modifications to frozen engine/A2L/report/app-binding paths, and zero new raw `#RRGGBB` hex literals.

## Batch-end canon fold (`REQUIREMENTS.md`)

- Folded `R-PE-V2.15` through `R-PE-V2.46` (32 strict single-sentence EARS requirements) directly after `R-PE-V2.14` in `REQUIREMENTS.md` (`S15.10c`).
- Verified with `pytest -q tests/test_requirements_canon.py`: `11 passed in 0.48s` (all `R-DOC-CANON.1`..`.11` guards green).
- Files: `REQUIREMENTS.md`.

## Batch-wide Code-Wire layered extraction (`extract/diff-report.md`)

How it was built:
- Marks were written inside a throwaway `--no-hardlinks` git clone only; the working tree was never marked.
- Layered extraction read all five committed increment graphs (`inc-1/graph.md` .. `inc-5/graph.md`) across `s19_app/tui`.
- Result: `138` marks written, `138` graph nodes parsed, `0` nodes without code, `231` real calls between marked nodes, `89` findings (`87` drift, `2` info), `0` parse failures.

Rulings by finding kind (no code regression):

| Kind | Count | Ruling |
|---|---|---|
| Input in graph, not a parameter in code | 1 | `PatchEditorPanel.hide_save_prompt` listed implicit `self` in `inc-2/graph.md`; Python signature matches all callers. |
| Input type mismatch | 3 | Compatible `Union[...]` vs `|` annotation spelling (`mem_map`, `document` in `panel.py`/`entries.py`). |
| Parameter unannotated in code | 50 | Pre-existing unannotated method parameters in `definition_bench.py`, `sheet.py`, and `bench_sheet.py` retained to match surrounding codebase conventions without unnecessary churn. |
| Default value mismatch | 24 | Optional keyword defaults added in code (`None`, `False`, `_UNSET`, `"phys"`, `"raw"`, `"little"`); every caller contract holds. |
| Output type mismatch | 6 | Compatible `Optional[T]` / `Tuple[...]` vs `T | None` / `tuple[...]` spelling in `patch_four_base.py` and `patch_raw_packer.py`. |
| Return unannotated in code | 3 | Inner closure / Textual lifecycle helper signatures; return values match graph contracts. |
| Info (`--layered` node replacement / bare container) | 2 | Expected: 16 nodes superseded across `inc-2`..`inc-5` (`PatchEditorPanel.*`, `ArrayBenchSheet.*`) and bare `dict` container annotation on `_tool_results`. |

## Empirical Before -> After Pilot Measurements (`118x34` & `80x24`)

Measured headlessly on final HEAD using `baseline_probe.py`'s exact 9-parameter calibration fixture (`ecu_cal_demo.s19` + `CAL_DEMO` A2L) with real keyboard events (zero `.focus()` shortcuts):

| Journey | Viewport | Baseline (`98167f438`) | After Track 3 | Delta | Verified Output |
|---|---|---|---|---|---|
| `J-Raw` (no A2L, 4 B `0x1000` -> Apply -> Write) | `118x34` & `80x24` | 51 keys (29 Tabs, 50.0–52.9% dead sheet) | **22 keys (0 Tabs, 0.0% dead sheet)** | -56.9% keys, -100% Tabs | `DE AD BE EF` written to disk |
| `J-Scalar (Phys)` (`CAL_BOOST_F32` row 1 -> `2.25`) | `118x34` & `80x24` | 29 keys to Apply (20 Tabs, 16/20 clipped at `118x34`) | **9 keys to Apply / 10 to Write (0 Tabs, 16/16 unclipped)** | -69.0% keys, -100% Tabs | `2.25f` written to disk |
| `J-Scalar (Hex)` (`CAL_GAIN_LIN` row 2 -> `32 00`) | `118x34` & `80x24` | 31 keys to Apply (20 Tabs) | **11 keys to Apply / 12 to Write (0 Tabs)** | -64.5% keys, -100% Tabs | `32 00` written to disk |
| `J-Bench` (9-row fixture `CAL_BLK_U16` row 6 -> `[0]=500,[3]=800,i`) | `118x34` & `80x24` | 34 keys to Stage / 51 to Apply (4 / 20 Tabs) | **22 to Stage / 23 to Apply (0 Tabs)** (row 0: **16 / 17**) | -35.3% Stage, -54.9% Apply | RAM `(500, 600, 700, 800)` exact |

## Defect Verification (`B1`..`B7`)

- `B1` (`RAT_FUNC` 10x silent corruption): fixed (`inc-1`, `R-PE-V2.15`).
- `B2a` (`TAB_INTP`/`TAB_NOINTP`), `B2b` (`BIT_MASK`), `B2c` (`FLOAT+LINEAR`): fixed (`inc-1`, `R-PE-V2.15`).
- `B3` (dead live bench preview): fixed (`inc-1`, `R-PE-V2.19`).
- `B4` (stale-endpoint `i`/`m` over unedited values): fixed (`inc-1`, `R-PE-V2.20`; 1-key `i`/`m` in `inc-4`, `R-PE-V2.39`).
- `B5` (`0x` logical word vs wire LE/BE): fixed (`inc-1`, `R-PE-V2.16`).
- `B6` (1-key `Alt+N` / `[Snap]` precision recovery): fixed (`inc-1`, `R-PE-V2.17`).
- `B7` (inline `STD_AXIS` breakpoint editing): fixed (`inc-5`, `R-PE-V2.42`..`R-PE-V2.45`).

## Post-CI Fixes (PR #224 full 4-shard CI)

- **Queued bench stage during held encode (`R-PE-BENCH.70/4`):** In `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py` (`_stage_button_pressed` and `action_stage_record`), narrowed the re-decode guard from `state.values is None or state.job == "decode"` to `state.values is None or (has_dirty and state.job == "decode")` so non-dirty `Alt+S` / Stage on an already-decoded edited record still queues behind a held first record's encode (`test_r_pe_bench_70_4_a_second_stage_asked_during_the_first_ones_held_encode_is_staged_too`).
- **Modal dialog census (`R-DLG.14`):** Updated `tests/test_b103_copy_quit_dialog.py::test_r_dlg_14_101_copy_quit_has_reachable_shared_opener` from `24` to `25` dialogs to register `BenchPasteModal` (`R-PE-V2.40`, `dialogs_without_opener == []`).
- Verified locally (`35 passed` across `test_r_pe_bench_70_4`, `test_r_dlg_14_101`, `test_r_pe_bench_102_2`, and `test_patch_v2_workbench.py`) and re-sealed `--stage END`.
