# Increment plan

| Increment | Stories | Scope | Order | Shared interfaces |
|---|---|---|---|---|
| inc-1 | US-PUX1 | Staged-only filter toggle (`Staged (N)` via `Alt+G`) and one-step Unstage or Delete from Staging Sheet, Bench, and Patch script ledger with positional row jump | 1 | none |
| inc-2 | US-PUX2 | Live Staged JSON tab replacing the pre-filled mock buffer, inline `Validate & Refresh` verdict pipeline, explicit Paste Import toggle, and live-seeded `Edit JSON` | 2 | none |
| inc-3 | US-PUX3 | Discoverable Whole-Bytes Type-Over Editor prefilled from the selected A2L symbol with selectable overwrite datatype (`bool`, `int`, `hex`, `ascii`, `utf`), preserved untouched tail bytes, zero forced padding, and 5-representation live readout | 3 | `patch_raw_packer.py` type-over contract, `StagingSheet` entry/exit trigger |
| inc-4 | US-PUX4 | Guided Patch Editor to Funnel `${VAR}` binding with name and round-trip guards, `text` (`value`) vs `hex` (`bytes`) emit mode, defaults preview, Flow Builder sync, and Flow Variable detect/remove controls | 4 | `ChangeEntry` Funnel binding metadata, `flow_screens.py` variable table |

## Read-back

This batch upgrades the s19tui Patch Editor across four increments after a `/tui-design` prototype round: making staged entries continuously visible and unstageable from every view (`inc-1`), replacing the mock-heavy JSON tab with a live serialized view and `Validate & Refresh` workflow (`inc-2`), turning the detached Whole-Bytes panel into a prefilled in-place type-over editor supporting bool, int, hex, ascii, and utf without forced field padding (`inc-3`), and connecting Patch Editor staged entries directly to guarded Funnel variable bindings and Flow Builder (`inc-4`).

## Assumptions

| Assumption | Probe | Observed output | Verdict | Ruling |
|---|---|---|---|---|
| Revert in StagingSheet unstages an already-staged ChangeService entry today | `s19_app/tui/screens_directionb/patch_editor/sheet.py:473-475` | `_revert_button_pressed` only calls `self._on_formula_escape()` at line 475, clearing `pending` without calling `remove_entry` | FALSE | Wire dynamic `Discard` (pending draft) vs `Unstage` (staged ChangeService entry) plus `Delete` shortcut in increment 1. |
| JSON tab shows live staged changes cleanly and seeds Edit JSON from them | `s19_app/tui/screens_directionb/patch_editor/document.py:355-357` | `#patch_paste_text` yields `DUMMY_CHANGESET_TEXT` at line 356 and `actions.py:206-208` passes that buffer to `EditJsonRequested` | FALSE | Make `#patch_json_view` primary, remove mock pre-fill from the active view, add `Validate & Refresh`, and seed `Edit JSON` from the live document in increment 2. |
| Opening Raw Target Pane (`Alt+R`) prefills the selected A2L parameter bytes | `s19_app/tui/screens_directionb/patch_editor/panel.py:813-833` | `action_toggle_raw_target` focuses `#patch_raw_addr_input` at line 825 without calling `load_entry` | FALSE | Prefill selected symbol address, span, endianness, existing bytes, and add a visible Whole-Bytes trigger in increment 3. |
| Four-base editor supports Binary/Bool, strict ASCII, and arbitrary-offset type-over without padding | `s19_app/tui/patch_four_base.py:86` | `BASES = ("phys", "dec", "hex", "utf")` at line 86 and lines `1243-1245` fail on `len(enc) > elem_sz` then `ljust` pad with `0x00` | FALSE | Add dedicated in-place type-over across `bool`, `int`, `hex`, `ascii`, and `utf` preserving untouched tail bytes in increment 3. |
| Patch Editor already exposes Funnel `${VAR}` binding controls | `s19_app/tui/services/flow_model.py:261-263` | `FUNNEL_NAME_RE` and `substitute_funnel` exist at lines `261-263`, while `grep -rn -i funnel s19_app/tui/screens_directionb/patch_editor/` yields 0 UI matches (1 comment at line `entries.py:360`) | FALSE | Build guided Patch Editor to Funnel binding, `text`/`hex` emit mode, guards, and Flow Builder sync in increment 4. |
