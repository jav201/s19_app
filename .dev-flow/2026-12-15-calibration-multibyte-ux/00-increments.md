# Increment plan

Commission (operator, 2026-12-15): Calibration & Multi-Byte Input UX Overhaul on Patch Editor V2 (`main @ 98167f438`), executing approved decisions D1-A, D2-A, D3-A, D4-A, and D5-A under `/dev-flow` and `/tui-design` gates.

Facts at E0:
- Empirical baseline (`baseline_probe.py`, Textual 8.2.8 `Pilot` at `118x34` and `80x24`): `J-Raw` takes 51 keys (29 Tabs, 52.9% dead sheet); `J-Scalar` takes 29-31 keys (20 Tabs, 4 rows clipped in `#v2_right_pane` at `118x34`); `J-Bench` takes 34 keys to stage (51 to Apply); `80x24` pushes `Apply` below the fold.
- Seven reproduced defects (`B1` CRITICAL silent 10x corruption on `RAT_FUNC`, `B2a` `TAB_INTP`/`TAB_NOINTP`, `B2b` `BIT_MASK`, `B2c` `FLOAT+LINEAR`, `B3` dead live bench preview, `B4` stale-endpoint `i`/`m`/`d`/`p`, `B5` `0x` logical word vs LE wire hex, `B6` missing 1-key snap on precision refusal, `B7` read-only inline `STD_AXIS`).
- `REQUIREMENTS.md` S15 Patch Editor V2 ends at `R-PE-V2.14`, so this batch allocates `R-PE-V2.15` onward with zero new `AT-*` or `TC-*` ids and zero new `tests/test_*.py` files.
- Engine-frozen paths (`s19_app/core.py`, `hexfile.py`, `range_index.py`, `validation/`, `tui/a2l.py`, `tui/mac.py`, `tui/color_policy.py`), `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `s19_app/tui/a2l_definition.py` (which already supports `("X", k)` and `("Y", k)` in `encode_values`), `s19_app/tui/services/*report*`, and `tests/test_tui_patch_json.py::_EXCLUDED_LITERALS` stay untouched (0 new raw hex literals).
- Each increment touches at most 4 source files; tests are uncapped and added inside existing test modules.

| Increment | Stories | Scope | Order | Shared interfaces |
|---|---|---|---|---|
| inc-1 | US-1, US-2 | Canonical `a2l_definition` transcoding in `patch_four_base.py` (fixing `B1`, `B2a`, `B2b`, `B2c`, `B5`, `B6`), live bench draft preview (`B3`), edited-cell overlay in `definition_bench.py` (`B4`), compact inline `was` rows freeing 4 vertical rows, `Alt+P/D/X/U` base jumps, auto-select on row advance, and `Alt+N` / `[Snap]` in `sheet.py` and `bench_sheet.py` | 1 | `FourBasePair.snap_candidate`, `StagingSheet._focus_base`, `ArrayBenchSheet._live_bench_draft` |
| inc-2 | US-3, US-4 | Direct focus landing on `6` via `PatchEditorPanel.primary_focus_target()` in `navigation.py`, panel-local Commit Pipeline bindings (`Alt+V/A/W/J`, `Alt+R`) and 4-stage lifecycle stepper in `panel.py`, docked Commit Pipeline Bar with auto-focus on `Write file` and `Enter` submit in `actions.py`, and `80x24` unclipped layout styles in `styles.tcss` | 2 | `PatchEditorPanel.primary_focus_target`, `PatchEditorPanel.refresh_lifecycle_stepper`, `PatchEditorPanel.action_toggle_raw_target` |
| inc-3 | US-5, US-6 | Pure C-7 multi-byte LE/BE packer (`u8`, `u16`, `u32`, `f32`, `raw`, `utf8`) and 16-byte `WAS`/`NOW` slice in `patch_raw_packer.py`, Adaptive Top Target replacing dead no-A2L sheet and toggleable via `Alt+R` with `Alt+T`/`Alt+E` in `layout.py`, `Enter` submit and ledger row re-edit in `entries.py`, and responsive styles in `styles.tcss` | 3 | `pack_raw_target`, `PatchEditorPanel._sync_raw_target_mode` |
| inc-4 | US-7, US-8 | Pure 2D TSV/CSV/spaced-hex paste parser in `definition_bench.py`, direct spreadsheet typing (`0-9`, `-`, `.`, `+`), arrow commit-and-step, 1-key `i`/`m`, and `Alt+B` / multi-line `Ctrl+V` trigger in `bench_sheet.py`, 2D preview/confirm modal in `bench_paste_modal.py`, and styles in `styles.tcss` | 4 | `parse_2d_paste`, `BenchPasteModal` |
| inc-5 | US-9, US-10 | Interactive inline `STD_AXIS` header rows in `definition_bench_view.py`, `a` breakpoint cursor toggle and atomic combined axis-and-value staging through existing `a2l_definition.encode_values` in `bench_sheet.py`, and Patch Editor help/legend reconciliation in `window_help.py` | 5 | none |

## User stories

**US-1.** As a calibration engineer, I want 4-base physical, decimal, hex, and UTF-8 transcoding to delegate canonically through A2L definitions across `RAT_FUNC`, `TAB_INTP`, `TAB_NOINTP`, `BIT_MASK`, and `FLOAT+LINEAR`, distinguish `LE`/`BE` wire bytes from `0x` logical words, and offer 1-key `Alt+N` snap on precision refusals, so that editing in any base never silently corrupts ECU bytes.

**US-2.** As a calibration engineer, I want bench typing to update the 4-base preview and `S19 MEMORY` live before `Enter`, bench tools (`i`, `m`, `d`, `p`) to operate on my edited cells, and the right pane to fit unclipped at `118x34` with direct `Alt+P/D/X/U` base jumps, so that I verify byte impact before committing.

**US-3.** As a calibration engineer, I want pressing `6` to land focus directly on the active calibration target and Commit Pipeline shortcuts (`Alt+V`, `Alt+A`, `Alt+W`, `Alt+J`) plus auto-focus on `Write file` after Apply, so that scalar and raw edits take zero wasted Tab hops and `Apply` never falls off-screen at `80x24`.

**US-4.** As a calibration engineer, I want a clear read-only 4-stage lifecycle stepper (`Draft -> Staged -> Applied (RAM) -> Written (disk)`) driven from real panel state, so that RAM-only patches are never confused with written files.

**US-5.** As a calibration engineer working on an S19 file without an A2L, I want the top canvas to adapt into a typed multi-byte LE/BE Raw Target Packer (toggleable anytime via `Alt+R`) with a live 16-byte `WAS`/`NOW` slice, so that half the screen is never wasted on an empty A2L notice.

**US-6.** As a calibration engineer editing raw ledger entries, I want `Enter` in the raw packer to stage immediately and `Enter` on a ledger row to reload it for editing, so that an end-to-end 4-byte raw patch completes in at most 23 keystrokes.

**US-7.** As a calibration engineer tuning curves, maps, and `VAL_BLK` tables, I want direct spreadsheet typing, arrow commit-and-step, and 1-key `i` (Interpolate) and `m` (Smooth), so that multi-cell edits complete in at most 17 keystrokes to stage and 18 to Apply.

**US-8.** As a calibration engineer pasting tables from Excel, INCA, or vCDM, I want `Alt+B` and multi-line `Ctrl+V` to open a 2D Bulk Paste preview modal supporting TSV, CSV, and spaced hex with fail-closed bounds checks and single-step undo, so that whole calibration slices land accurately without cell-by-cell typing.

**US-9.** As a calibration engineer tuning `STD_AXIS` curves and maps, I want pressing `a` in the bench to edit inline axis breakpoints and stage axis and value changes atomically with monotony validation, so that I do not have to calculate raw byte offsets by hand.

**US-10.** As a calibration engineer, I want the Patch Editor help modal (`?`) and legend to document every live panel-local binding with zero phantom keys, so that every shortcut is discoverable in the terminal.
