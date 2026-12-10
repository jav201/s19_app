# Batch Plan — U2 Layout Clipping, Linux LoadDialog, Patch/CDFX Ergonomics & Static Gate Sweep (`2026-12-10-u2-layout-linux-ergonomics`)

- **Branch:** `feat/u2-layout-linux-ergonomics` (from `main @ a2188388c`)
- **Input Audit:** Remaining open findings from ISO 9241-210 usability audit (`UX-04, UX-06[tail], UX-09, UX-10, UX-12, UX-13, UX-15[empty hints], UX-17, UX-18`) plus `#memory_map_panel:focus` zero-shift fix (`test_map_click_chain.py`).

## User Stories
- **US-U2-1:** As an engineer using `s19_app` across `80×24` and `136×48` terminals, I want zero off-screen widget clipping across A2L Explorer, CDFX Import, and Full Cal Set Compare, CDFX Import landing focus directly on `#cdfx_imp_path`, Full Cal path inputs showing filename tails, readable disabled pagination chips (`CR >= 3.0:1`), and zero-shift `#memory_map_panel:focus` cues so band-bar clicks never drift.
- **US-U2-2:** As a Linux/Pop!_OS operator opening `LoadDialog`, I want Recent Sources persisted cleanly under `XDG_STATE_HOME` / `~/.local/state/s19_app` (keeping Windows `LOCALAPPDATA` behavior verbatim) with an OS-appropriate path placeholder instead of hardcoded `C:\path\to\...`.
- **US-U2-3:** As a calibration engineer editing parameters in Patch Editor V2 or viewing empty A2L/MAC tables, I want `/` to focus `#patch_param_filter` (retiring stale `"Use the rail"` copy), immediate `Phys` sync on arrival, and concise guided empty-state hints on A2L & MAC tables.
- **US-U2-4:** As a maintainer running static and runtime TUI quality gates, I want the live Textual 8.2.8 `Select.BLANK` bug in CRC Designer fixed (`Select.NULL`), `.notify(..., markup=False)` enforced on dynamic notices, `.set_classes()` replaced with `.set_class()`, and all remaining 2-cell emoji glyphs (`⚠`/`☑`/`✖`) replaced with 1-cell safe alternatives so `tui_lint.py s19_app/tui` reports `0 errors, 0 warnings`.

## Increments (`≤ 4` SOURCE files each)
1. **Inc 1 — Layout Clipping, CDFX/Full-Cal Ergonomics, Contrast & Zero-Shift Map Focus (`R-U2.1`..`R-U2.6`):** `s19_app/tui/app/compose_screens.py`, `s19_app/tui/screens_directionb/cdfx_import.py`, `s19_app/tui/screens_directionb/full_cal_compare.py`, `s19_app/tui/styles.tcss` (`4/4` SOURCE files).
2. **Inc 2 — Linux `LoadDialog` Recent Sources & OS-Aware Placeholder (`UX-09`):** `≤ 4` SOURCE files (`workspace.py`, `screens.py`, etc.).
3. **Inc 3 — Patch Editor V2 Ergonomics & Guided Empty A2L/MAC Tables (`UX-10`, `UX-15`):** `≤ 4` SOURCE files.
4. **Inc 4 — CRC `Select.NULL`, `.notify(markup=False)` & `.set_classes()` (`UX-12`, `UX-17` part 1):** `4/4` SOURCE files (`crc_designer_view.py`, `capped_text_area.py`, `screens.py`, `ab_diff.py` / `flow_screens.py`).
5. **Inc 5 — Remaining `TUI-GLYPH-01` & `.set_classes()` Static Lint Sweep to `0E/0W` (`UX-17` part 2):** partitioned strictly `≤ 4` SOURCE files per increment.
