# Requirements, calibration multibyte UX, increment 1

## User stories

**US-1.** As a calibration engineer, I want 4-base physical, decimal, hex, and UTF-8 transcoding to delegate canonically through A2L definitions across `RAT_FUNC`, `TAB_INTP`, `TAB_NOINTP`, `BIT_MASK`, and floating-point `LINEAR` conversion, distinguish wire byte order from `0x` logical word hex, and offer one-key `Alt+N` snap on precision refusals, so that editing in any base never silently corrupts ECU bytes.

**US-2.** As a calibration engineer, I want bench typing to update the 4-base preview and `S19 MEMORY` live before `Enter`, bench interpolation and smoothing to operate on edited cells, and the right pane to fit unclipped at `118x34` with direct `Alt+P`, `Alt+D`, `Alt+X`, and `Alt+U` base jumps, so that I verify byte impact before committing.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PE-V2.15 | When 4-base decoding or scalar byte packing processes an A2L scalar or bench parameter with `RAT_FUNC`, `TAB_INTP`, `TAB_NOINTP`, `BIT_MASK`, or floating-point `LINEAR` conversion, the system shall delegate transcoding through canonical A2L definition decode and encode so wire bytes round-trip to the exact target bytes. [US-1] | 5/5 conversion forms | a mutant that bypasses canonical conversion on RAT_FUNC and reproduces 10x raw corruption |
| R-PE-V2.16 | When a multi-byte numeric hex input on a scalar or bench row carries a single `0x` logical word literal, the system shall decode it as a most-significant-byte-first logical integer in the parameter byte order and show both wire byte order (`Hex LE` or `Hex BE`) and the logical word (`Word 0x`) in the right pane. [US-1] | 2/2 byte orders | a mutant that strips `0x` and reads logical word hex in wire byte order |
| R-PE-V2.17 | If an entered scalar or active bench cursor value produces a precision, non-integral, or non-table encoding refusal with a nearest representable stored candidate, then the system shall expose that candidate for one-key snap via `Alt+N` or the Snap button so activating snap replaces only the refused target value and clears the refusal. [US-1] | 3/3 refusal classes | a mutant that drops snap candidate extraction and leaves Snap inactive |
| R-PE-V2.18 | If 4-base decoding receives malformed or over-width `0x` word syntax, a non-fitting `BIT_MASK` decimal or non-mask hex bit change, non-ASCII or over-length decimal digits, non-finite IEEE754 bytes, or control characters and markup brackets in error text, then the system shall refuse fail-closed with a bounded scrubbed literal error message and stage zero entries. [US-1] | 5/5 hostile classes | a mutant that accepts out-of-width logical word hex without refusal |
| R-PE-V2.19 | When the operator types an unsaved draft value into any base input on an array, curve, or map bench row before `Enter`, the system shall interpret the draft under the active bench tool and immediately update the 4-base fields, the verdict banner, and the `S19 MEMORY` `NOW` bytes from that live draft. [US-2] | >= 1 live update | a mutant that ignores live unsaved bench draft text until Enter |
| R-PE-V2.20 | When the operator applies Interpolate or Smooth on a bench selection after editing cells in the bench draft, the system shall compute interior values from the edited bench values, refuse invalid non-numeric edited cells in selection, and preserve image-baseline arithmetic for delta and percent tools. [US-2] | 2/2 tools | a mutant that reads unedited image numbers instead of bench edits during interpolation |
| R-PE-V2.21 | When the operator presses `Alt+P`, `Alt+D`, `Alt+X`, or `Alt+U` in the staging sheet, the system shall focus and select the matching base input, and on row advance after staging with a base input focused select the new row text so typing overwrites immediately. [US-2] | 4/4 base jumps | a mutant that leaves base input text unselected after row advance |
| R-PE-V2.22 | The system shall render each base `was` indicator inline on its base input row with bounded width so the 4-base editor, verdict, `S19 MEMORY`, and action buttons fit with zero clipped rows at `118x34`, keep the 4-base model free of Textual imports and raw hex literals, and add zero Textual imports or new raw hex literals to the bench model. [US-2] | <= 16 pane rows | a mutant that restores stacked two-row was lines causing vertical overflow at 118x34 |

## Slice

| Function | File | Requirements |
|---|---|---|
| _scalar_element_def | s19_app/tui/patch_four_base.py | R-PE-V2.15, R-PE-V2.18, R-PE-V2.22 |
| _pack_scalar | s19_app/tui/patch_four_base.py | R-PE-V2.15, R-PE-V2.22 |
| snap_candidate_for_refusal | s19_app/tui/patch_four_base.py | R-PE-V2.17, R-PE-V2.18 |
| four_base_for_row | s19_app/tui/patch_four_base.py | R-PE-V2.15, R-PE-V2.16, R-PE-V2.17, R-PE-V2.19, R-PE-V2.22 |
| _parse_logical_hex_word | s19_app/tui/patch_four_base.py | R-PE-V2.16, R-PE-V2.18 |
| decode_base_input | s19_app/tui/patch_four_base.py | R-PE-V2.15, R-PE-V2.16, R-PE-V2.18 |
| decode_bench_base_input | s19_app/tui/patch_four_base.py | R-PE-V2.15, R-PE-V2.16, R-PE-V2.18 |
| _decode_chunk_bytes | s19_app/tui/patch_four_base.py | R-PE-V2.15, R-PE-V2.18 |
| _tool_results | s19_app/tui/definition_bench.py | R-PE-V2.20, R-PE-V2.22 |
| _precheck | s19_app/tui/definition_bench.py | R-PE-V2.20 |
| StagingSheet.compose | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PE-V2.17, R-PE-V2.18, R-PE-V2.22 |
| StagingSheet._live_bench_draft | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PE-V2.19 |
| StagingSheet._on_secondary_base_input | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PE-V2.15, R-PE-V2.16, R-PE-V2.18 |
| StagingSheet._focus_base | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PE-V2.21 |
| StagingSheet.action_snap_precision | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PE-V2.17 |
| StagingSheet.select_after | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PE-V2.21 |
| StagingSheet._paint_v2_pane | s19_app/tui/screens_directionb/patch_editor/sheet.py | R-PE-V2.16, R-PE-V2.17, R-PE-V2.19, R-PE-V2.22 |
| ArrayBenchSheet._live_bench_draft | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.19 |
| ArrayBenchSheet._on_secondary_base_input | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.15, R-PE-V2.16, R-PE-V2.19 |
| ArrayBenchSheet.action_snap_precision | s19_app/tui/screens_directionb/patch_editor/bench_sheet.py | R-PE-V2.17 |
