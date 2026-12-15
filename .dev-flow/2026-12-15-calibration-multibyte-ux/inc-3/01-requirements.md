# Requirements, calibration multibyte UX, increment 3

## User stories

**US-5.** As a calibration engineer working on an S19 file without an A2L, I want the top canvas to adapt into a typed multi-byte LE/BE Raw Target Packer (toggleable anytime via `Alt+R`) with a live 16-byte `WAS`/`NOW` slice, so that half the screen is never wasted on an empty A2L notice.

**US-6.** As a calibration engineer editing raw ledger entries, I want `Enter` in the raw packer to stage immediately and `Enter` on a ledger row to reload it for editing, so that an end-to-end 4-byte raw patch completes in at most 23 keystrokes.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PE-V2.30 | When the raw target packer encodes an address and value across `raw`, `u8`, `u16`, `u32`, `f32`, or `utf8` in little-endian or big-endian byte order, the system shall produce canonical `0x` hex addresses, exact wire bytes, a logical hex word readout for multi-byte numeric kinds, and a 16-byte aligned `WAS` and `NOW` memory context slice without importing Textual or introducing raw hex colour literals. [US-5] | 6/6 payload kinds | a mutant that swaps little-endian and big-endian packing for multi-byte values |
| R-PE-V2.31 | If the raw target packer receives an invalid, non-ASCII, or 32-bit-overflowing address or byte span, malformed or odd-nibble hex bytes, an out-of-range integer, a non-finite or overflowing float or non-finite IEEE754 hex pattern, an empty or control-character UTF-8 string, or a payload exceeding the 256-byte cap, then the system shall refuse fail-closed with a scrubbed literal error message and stage zero ledger entries and flag valid payloads outside loaded image addresses as out of range. [US-5] | 6/6 hostile classes | a mutant that accepts NaN or 1e39 floats or 32-bit span overflow without refusal |
| R-PE-V2.32 | While an image is loaded without an A2L or after toggling `Alt+R`, the system shall show the interactive Raw Target Packer inside the top sheet window with `Alt+T` kind cycling and `Alt+E` endianness toggling, keep the staging sheet active on empty startup or zero-match A2L filters, clear manual raw override on fresh A2L attach or image unload, rehome focus cleanly on automatic switcher transitions, and preserve all shipped widget identifiers, button homes, and help label contracts. [US-5] | 3/3 activation modes | a mutant that leaves the dead empty A2L sheet active after loading an S19 without A2L |
| R-PE-V2.33 | When the operator patches a four-byte raw address on an S19 image with no A2L from Workspace through Apply and Write file using real keyboard events, the system shall land focus on the raw target address input, complete staging through disk write in at most 23 keypresses and at most 2 Tabs at both `118x34` and `80x24`, and write the exact patched bytes to disk. [US-6] | <= 23 keys / <= 2 Tabs | a mutant that leaves focus on the outer panel on switch 6 causing extra Tab hops |
| R-PE-V2.34 | When the operator presses `Enter` inside the raw target address input, raw target value input, or a row of the patch script ledger table, the system shall advance focus from address to value, stage or update unique existing address entries cleanly without duplicate-address refusal, refuse ambiguous duplicate-address raw overwrites with a warning leaving all rows unchanged, and switch to the visible raw target pane with the selected ledger row loaded into raw target and Inspector inputs. [US-6] | 3/3 Enter routes | a mutant that dispatches add instead of edit on reloaded addresses causing duplicate refusal |
| R-PE-V2.35 | While the Raw Target Packer renders at `80x24` or `118x34`, the system shall fit its mode bar, labelled Address and Bytes inputs, verdict, and live 16-byte memory preview inside the top sheet window without clipping or compositor overlap, and keep focus on the panel container after a background image load onto an already-open empty Patch Editor so single-key navigation remains active. [US-5] | <= 0 clipped controls | a mutant that steals focus into the raw address input during a background image load on Patch |

## Slice

| Function | File | Requirements |
|---|---|---|
| parse_raw_address | s19_app/tui/patch_raw_packer.py | R-PE-V2.30, R-PE-V2.31 |
| _build_mem_slices | s19_app/tui/patch_raw_packer.py | R-PE-V2.30, R-PE-V2.31 |
| pack_raw_target | s19_app/tui/patch_raw_packer.py | R-PE-V2.30, R-PE-V2.31 |
| format_raw_entry_reload | s19_app/tui/patch_raw_packer.py | R-PE-V2.34 |
| RawTargetPane.compose | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PE-V2.32, R-PE-V2.35 |
| RawTargetPane.set_mem_map | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PE-V2.32, R-PE-V2.35 |
| RawTargetPane.action_cycle_raw_kind | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PE-V2.32 |
| RawTargetPane.action_cycle_raw_endian | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PE-V2.32 |
| RawTargetPane.load_entry | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PE-V2.34 |
| RawTargetPane._refresh_preview | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PE-V2.30, R-PE-V2.31, R-PE-V2.35 |
| RawTargetPane.on_input_changed | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PE-V2.30, R-PE-V2.31 |
| RawTargetPane.on_input_submitted | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PE-V2.31, R-PE-V2.33, R-PE-V2.34 |
| LayoutMixin.compose | s19_app/tui/screens_directionb/patch_editor/layout.py | R-PE-V2.32, R-PE-V2.35 |
| EntriesMixin.on_raw_target_pane_raw_target_submitted | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PE-V2.33, R-PE-V2.34 |
| EntriesMixin.on_data_table_row_selected | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PE-V2.34 |
| EntriesMixin.refresh_entries | s19_app/tui/screens_directionb/patch_editor/entries.py | R-PE-V2.32 |
| PatchEditorPanel._raw_target_active | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.32, R-PE-V2.35 |
| PatchEditorPanel._sync_raw_target_mode | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.32, R-PE-V2.35 |
| PatchEditorPanel.action_toggle_raw_target | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.32 |
| PatchEditorPanel._raw_addr_focus_target | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.33, R-PE-V2.35 |
| PatchEditorPanel.primary_focus_target | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.33, R-PE-V2.35 |
| PatchEditorPanel._focus_raw_addr_if_on_panel | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.33, R-PE-V2.35 |
| PatchEditorPanel.on_show | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.33, R-PE-V2.35 |
| PatchEditorPanel.refresh_entries | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.32, R-PE-V2.33, R-PE-V2.35 |
| PatchEditorPanel.set_image_mem_map | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.32, R-PE-V2.35 |
| PatchEditorPanel._on_a2l_parameter_picker_view_changed | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.32 |
| PatchEditorPanel.hide_save_prompt | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.35 |
