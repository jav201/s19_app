# Backlog Item — Patch Editor UX & Multi-Representation Value Revamp

- **Logged:** 2026-12-07 (operator request — queued **after** current PR #215 merge + F2 Flow Report Block batch)
- **Status:** Logged / Pending `/tui-design` prototype round
- **Target module:** `s19_app/tui/definition_sheet.py`, `s19_app/tui/screens_directionb/patch_editor/` (`sheet.py`, `bench_sheet.py`, `layout.py`, `panel.py`)

## Operator Problem Statement
1. **Missing multi-base live visibility:** When changing calibration variable values in the Patch Editor, the UI does **not** show the corresponding **Hex**, **Decimal (raw stored)**, or **UTF-8 / ASCII** representations alongside the physical value.
2. **Cluttered / obstructive interface:** The layout gets in the way and editing calibration values is not intuitive (143-column horizontal scrolling grid, cramped 18-cell bottom `#patch_sheet_input` formula bar detached from the selected row, bottom `LANDS IN` tabs competing for vertical space, and manual Hex/String entry hidden inside the separate `Inspector` tab).

## Codebase Root Causes Confirmed
- `definition_sheet.py::_detail_definition` (`L534`) renders only a single muted definition metadata line for scalar `number` rows — no live `Physical | Raw Dec | Raw Hex | UTF-8` before→after breakdown.
- `patch_editor/sheet.py` (`L76`) pins `#patch_sheet_input` to `width: 18` at the bottom of the sheet and accepts physical input only; raw hex/dec/UTF input requires manually switching to `Inspector` -> `Use parameter` -> editing separate Address/String/Bytes fields -> `Add`/`Edit`.
- `patch_editor/layout.py` stacks `#patch_sheet_win` over `#patch_inspector` (`LANDS IN`), squeezing the editing surface and forcing horizontal scrolling even on common calibration edits.

## Proposed Redesign Direction (to prototype with `/tui-design` after F2 batch)
1. **Live 4-Way Representation Card (`Phys · Raw Dec · Raw Hex · UTF-8`)**
   - Always visible for the selected parameter (and updated keystroke-by-keystroke as `Before → After` while editing):
     - **Physical** (scaled with unit & limit bar)
     - **Decimal** (exact stored raw integer/float + endianness & datatype `u16`/`s16`/`f32`)
     - **Hex** (exact encoded ECU bytes, e.g. `01 2C -> 01 40`, highlighting changed bytes)
     - **UTF-8 / ASCII** (safe printable/escaped view for ASCII strings and byte runs)
2. **Direct Multi-Base Input Mode (No Tab Hunting)**
   - One roomy, clearly labeled Value Editor bar docked right below the selected row (or in a clean side inspector on wide viewports ≥120 cols) with 1-key input-mode chips: **`[Phys]` · `[Dec]` · `[Hex]` · `[UTF]`**.
   - Typing in **any** mode converts bidirectionally in real time via `a2l_definition` (`encode_definition` / `decode_definition`) and shows instant limit/precision/byte-length feedback before staging with `Enter`.
3. **Uncluttered Layout Hierarchy**
   - Make the **Staging Sheet + Multi-Base Value Editor** the calm primary workspace; turn `LANDS IN` (`Patch script / JSON / Checks`) into a collapsible bottom drawer (or narrow right pane on wide viewports) that opens when needed instead of cramping value editing.
   - Keep `Patch script` entry count + staged badge visible on a single 1-row summary bar (`3 staged · Apply · Save`) so staging → verifying → applying is 1 linear flow.
   - Extend the same `Phys | Dec | Hex | UTF` live readout into the Curve/Map/Array bench cell inspector.

## Next Step (When Scheduled)
- Run a `/tui-design` 3-variant runnable Textual prototype (`PE1`, `PE2`, `PE3`) mounted over real A2L/S19 fixtures with `tui_lint` + `tui_audit` + HTML decision board before writing production code via `/dev-flow`.
