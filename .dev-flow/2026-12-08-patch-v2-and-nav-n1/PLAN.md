# Batch Plan — Patch Editor V2 + Navigation N1 (`2026-12-08-patch-v2-and-nav-n1`)

- **Branch:** `feat/patch-v2-and-nav-n1` (from `main @ 0a4178992`)
- **Operator Decisions:**
  - Patch Editor Revamp: **`V2`** (Split Calibration Workbench — Left zero-scroll Staging Sheet/Bench + Right Simultaneous 4-Base Live Editor `Phys` / `Dec` / `Hex` / `UTF-8` & S19 Memory Context `WAS vs NOW` + `[Stage ⏎] [Revert Esc]`, slimmer 6-row `LANDS IN`).
  - App Navigation Menu: **`N1`** (Grouped 1-Row Top Menubar `Work / Inspect / Calibrate / Flows` + Floating Overlay Dropdowns, retiring the visible 22-col left rail and redundant screen title banners).
- **Prototype Evidence:**
  - `prototypes/patch_editor_revamp_proto/patch_editor_decision.html`
  - `prototypes/nav_and_patch_v2_proto/nav_and_patch_v2_decision.html`

## User Stories
- **US-PE-V2-1:** As a calibration engineer editing A2L variables in Patch Editor, I see live `Physical`, `Raw Dec`, `Raw Hex`, and `UTF-8` representations (`Before -> After`) plus surrounding S19 memory context across scalars, ASCII strings, enums, bit masks, curves, and maps, and can enter new values directly in any of the four bases.
- **US-PE-V2-2:** As a calibration engineer, the Patch Editor sheet fits my terminal with zero horizontal scrollbar and places the live 4-base editor directly alongside the selected row or bench cell instead of behind a cramped bottom input or detached Inspector tab.
- **US-NAV-N1-1:** As a power user of `s19_app`, I navigate all screens through a clean 1-row grouped top menubar (`Work / Inspect / Calibrate / Flows`) with non-reflowing floating dropdowns while keeping all keyboard shortcuts (`1`–`9`, `0`, `=`, `^K`).
- **US-NAV-N1-2:** As an engineer working in dense screens (`Patch Editor V2`, `A2L Explorer`, `Flow Builder`), retiring the 22-column left rail reclaims horizontal width across every screen so `V2`'s precision `Limits` track, 16-byte `ASCII` grid, and 8×8 `MAP` heatmap fit unclipped.

## Increments (`≤ 4` SOURCE files each)
1. **Inc 1 — Pure 4-Base Transcoder & Adaptive V2 Sheet Model (`R-PE-V2.1`..`R-PE-V2.8`):** `s19_app/tui/patch_four_base.py` (new, C-7 pure), `s19_app/tui/definition_sheet.py` (optional hook if needed — keep all batch-103 APIs backward-compatible).
2. **Inc 2 — Patch Editor V2 Split Calibration Workbench UI:** `s19_app/tui/screens_directionb/patch_editor/sheet.py`, `bench_sheet.py`, `panel.py`, `s19_app/tui/styles.tcss`.
3. **Inc 3 — Grouped Top Menubar & Floating Dropdown Widget (`N1` Component):** `s19_app/tui/top_menu.py` (new), `s19_app/tui/window_help.py`.
4. **Inc 4 — `N1` Shell Cutover (Remove 22-Col Left Rail) & Canon/Snapshot Closeout:** `s19_app/tui/app/core.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/styles.tcss`, `REQUIREMENTS.md`.
