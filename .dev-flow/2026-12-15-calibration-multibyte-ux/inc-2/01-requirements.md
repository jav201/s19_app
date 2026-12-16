# Requirements, calibration multibyte UX, increment 2

## User stories

**US-3.** As a calibration engineer, I want pressing `6` to land focus directly on the active calibration target and Commit Pipeline shortcuts (`Alt+V`, `Alt+A`, `Alt+W`, `Alt+J`, `Alt+R`) plus auto-focus on `Write file` after Apply, so that scalar and raw edits take zero wasted Tab hops and `Apply` never falls off-screen at `80x24`.

**US-4.** As a calibration engineer, I want a clear read-only 4-stage lifecycle stepper (`Draft -> Staged -> Applied (RAM) -> Written (disk)`) driven from real panel state, so that RAM-only patches are never confused with written files.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-PE-V2.23 | When the operator activates the Patch Editor screen or completes an A2L load on it, the system shall resolve focus through the panel primary target to land directly on the active raw-target address input in raw mode or on the calibration sheet body with A2L rows loaded, falling back to the panel container otherwise without post-load yank-back. [US-3] | >= 1 direct landing | a mutant that bypasses primary target delegation and lands on the outer panel container |
| R-PE-V2.24 | When the operator presses `Alt+V`, `Alt+A`, `Alt+W`, `Alt+J`, or `Alt+R` inside an active Patch Editor, the system shall dispatch validate, apply loaded changes, confirm save-back write, save JSON, or toggle raw target mode locally without modifying global app bindings or shipped button labels and show those key hints on the Commit Pipeline Bar. [US-3] | 5/5 local bindings | a mutant that drops the Alt+A apply shortcut or triggers patch actions on a hidden panel |
| R-PE-V2.25 | When an apply reveals the save-back prompt on an active Patch Editor, the system shall automatically focus the Write file confirm button without stealing focus on a hidden panel or behind an open modal so pressing Enter writes the patched image once, reject premature or duplicate `Alt+W` and Enter confirmations, and re-arm confirmation after a busy refusal leaving the prompt open. [US-3] | <= 0 extra keys | a mutant that leaves focus outside Write file after Apply or allows duplicate confirmations |
| R-PE-V2.26 | When the operator performs a scalar calibration edit from Workspace through Apply and Write file using real keyboard events, the system shall complete the physical-base path in at most 9 keypresses with 0 Tabs and the hex-base path in at most 11 keypresses with 0 Tabs. [US-3] | <= 9 phys / <= 11 hex keys | a mutant that disables direct focus landing or post-Apply Write file auto-focus causing extra keys |
| R-PE-V2.27 | When the operator presses Enter inside the Inspector address, bytes, string, or visible save-back filename input, the system shall advance focus from address to bytes and submit add-entry or single-shot save-back confirmation directly from the value and filename inputs. [US-3] | 4/4 submit paths | a mutant that ignores Enter submission inside Inspector and save-back inputs |
| R-PE-V2.28 | While the Patch Editor is mounted, the system shall render a read-only four-stage lifecycle stepper across Draft, Staged, Applied in RAM, and Written to disk using narrow non-colour-dependent state glyphs driven deterministically from document entries, RAM-apply state, and disk write completion with zero new raw hex literals and zero vertical rows stolen from the staging sheet. [US-4] | 4/4 lifecycle stages | a mutant that wipes stage 3 during post-apply entry refresh or leaves stage 4 stale after edits |
| R-PE-V2.29 | While the Patch Editor renders at `80x24` or `118x34`, the system shall keep the Commit Pipeline Bar controls visible at scroll 0 without clipping, dock the export prompt into the viewport on Apply at `80x24` without overlapping other controls, re-measure ribbon width after stepper reflow, and preserve all shipped widget identifiers, help labels, C-7 purity, and parent contracts. [US-3] | <= 0 off-screen controls | a mutant that omits compact-height bottom docking at 80x24 pushing Apply below the fold |

## Slice

| Function | File | Requirements |
|---|---|---|
| NavigationMixin._resolve_primary_target | s19_app/tui/app/navigation.py | R-PE-V2.23, R-PE-V2.26 |
| NavigationMixin._resolve_focus_target | s19_app/tui/app/navigation.py | R-PE-V2.23, R-PE-V2.26 |
| NavigationMixin._note_focus_landing | s19_app/tui/app/navigation.py | R-PE-V2.23 |
| NavigationMixin._rehome_placeholder_focus_after_load | s19_app/tui/app/navigation.py | R-PE-V2.23 |
| PatchEditorPanel.compose | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.28, R-PE-V2.29 |
| PatchEditorPanel._is_panel_active | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.24, R-PE-V2.25, R-PE-V2.29 |
| PatchEditorPanel.primary_focus_target | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.23, R-PE-V2.26 |
| PatchEditorPanel._lifecycle_stage | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.28 |
| PatchEditorPanel.refresh_lifecycle_stepper | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.28, R-PE-V2.29 |
| PatchEditorPanel._sync_responsive_chrome | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.24, R-PE-V2.28, R-PE-V2.29 |
| PatchEditorPanel.set_image_mem_map | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.28 |
| PatchEditorPanel.refresh_entries | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.28 |
| PatchEditorPanel.note_staged | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.28 |
| PatchEditorPanel.action_pipeline_validate | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.24 |
| PatchEditorPanel.action_pipeline_apply | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.24, R-PE-V2.26 |
| PatchEditorPanel.action_pipeline_write | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.24, R-PE-V2.25 |
| PatchEditorPanel.action_pipeline_save | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.24 |
| PatchEditorPanel.action_toggle_raw_target | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.24 |
| PatchEditorPanel._sync_raw_target_mode | s19_app/tui/screens_directionb/patch_editor/panel.py | R-PE-V2.24 |
| ActionsMixin._reset_saveback_if_still_open | s19_app/tui/screens_directionb/patch_editor/actions.py | R-PE-V2.25 |
| ActionsMixin._confirm_saveback | s19_app/tui/screens_directionb/patch_editor/actions.py | R-PE-V2.24, R-PE-V2.25, R-PE-V2.27 |
| ActionsMixin.on_input_submitted | s19_app/tui/screens_directionb/patch_editor/actions.py | R-PE-V2.27 |
| ActionsMixin.show_save_prompt | s19_app/tui/screens_directionb/patch_editor/actions.py | R-PE-V2.25, R-PE-V2.26, R-PE-V2.28, R-PE-V2.29 |
| ActionsMixin.hide_save_prompt | s19_app/tui/screens_directionb/patch_editor/actions.py | R-PE-V2.28, R-PE-V2.29 |
| ActionsMixin.show_before_after_prompt | s19_app/tui/screens_directionb/patch_editor/actions.py | R-PE-V2.28 |
| ActionsMixin.hide_before_after_prompt | s19_app/tui/screens_directionb/patch_editor/actions.py | R-PE-V2.28 |
| ActionsMixin._compose_doc_controls | s19_app/tui/screens_directionb/patch_editor/actions.py | R-PE-V2.24, R-PE-V2.29 |
| patch_editor_dock_styles | s19_app/tui/styles.tcss | R-PE-V2.28, R-PE-V2.29 |
