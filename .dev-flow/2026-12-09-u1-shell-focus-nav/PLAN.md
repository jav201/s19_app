# Batch Plan — U1 Shell Chrome, Focus Architecture & Unified Navigation (`2026-12-09-u1-shell-focus-nav`)

- **Branch:** `feat/u1-shell-focus-nav` (from `main @ aa0c4537b`)
- **Input Audit:** Full ISO 9241-210 read-only usability audit (18 findings `UX-01`–`UX-18`, 53 runtime `tui_audit` errors, 20 static `tui_lint` errors, 12 real GNOME VTE captures).
- **Operator Prototype Verdict:** **Variant B — Balanced Workbench** (4-row shell: merged 1-row N1 menubar + 1-row live status/conditional-busy ribbon with collapsible `[Log ▴]` drawer + reconciled 2-row KeyBar; verified across 15 real GNOME VTE PNGs at `80×24`, `118×30`, `136×48` in `prototypes/u1_shell_focus_proto/u1_decision_board.html`).
- **Explicit Operator Unfreeze Rulings (E0):**
  - **R1 (`CommandPalette`):** Update legacy `#command_palette` / `palette_is_open` assertions in `tests/test_tui_commandbar.py` to exercise the unified native Textual `CommandPalette` (`S19CommandProvider`), while keeping `S19TuiApp.BINDINGS` frozen.
  - **R2 (`WINDOW_KEYS` / KeyBar Row 1):** Unfreeze `WINDOW_KEYS` and update `tests/test_b97_key_bar.py` to remove duplicate `^p palette` from Row 1, remove Shift-required `U` from visible Row 2, and make Row 2 mode-aware for Compare Hub / Import CDFX / Reports Hub.
  - **R3 (Batch branch & commits):** Approved `feat/u1-shell-focus-nav` from `main @ aa0c4537b`, stopping at each increment Review Packet.

## User Stories
- **US-U1-1:** As a calibration engineer using `s19_app` across `80×24`, `118×30`, and `136×48` terminals, I want the shell to reclaim wasted fixed chrome (removing outer `Screen` padding, retiring the redundant `Header`, collapsing the 7-row idle status/progress/log pit into a 1-row live status ribbon with an inline busy-only progress indicator and collapsible `[Log ▴]` drawer, and compacting the Issues filter bar) so content never collapses to zero height at `80×24` and wide views gain 7–8 usable rows.
- **US-U1-2:** As a keyboard-first engineer, I want every screen transition to land visible dual-channel focus directly on the primary interactive widget (never an invisible outer container, hidden `0×0` button, or hidden N1 Left Rail), `TopMenuBar` buttons excluded from the Tab ring, `Esc` from Search returning focus to a live widget, 80-col menubar breadcrumb preserved, and `Ctrl+A` selecting all text in inputs.
- **US-U1-3:** As an operator switching across 12+ screens and sub-views (`Full Cal Set Compare`, `A2L/MAC Compare`, `Import CDFX`, `Reports Hub`, `Split/Join`), I want one unified fuzzy `CommandPalette` on `Ctrl+K` / `Ctrl+P` with native `Down` and `Esc` dismiss, reconciled N1 dropdown entries, and `Reports Hub` closing cleanly on `Esc` with accurate breadcrumbs.
- **US-U1-4:** As an operator relying on the 2-row KeyBar and `? Help`, I want Row 1 to show curated non-duplicate globals, Row 2 to accurately match the active sub-view without Shift-keys or `]` ejecting out of Compare Hub, and clicking `? Help` to open per-window `WindowHelpScreen` across all screens.

## Increments (`≤ 4` SOURCE files each)
1. **Inc 1 — Variant B Shell Chrome & Collapsible Log Drawer (`R-U1.1`..`R-U1.6`):** `s19_app/tui/app/core.py`, `s19_app/tui/app/shell.py`, `s19_app/tui/styles.tcss` (`3/4` SOURCE files).
2. **Inc 2 — Focus Architecture, Dual-Channel Cues & `Ctrl+A` Select-All (`R-U1.7`..`R-U1.12`):** `s19_app/tui/app/navigation.py`, `s19_app/tui/top_menu.py`, `s19_app/tui/os_clipboard_input.py`, `s19_app/tui/styles.tcss` (`4/4` SOURCE files).
3. **Inc 3 — Unified Native `CommandPalette`, N1 Menu & `Reports Hub` `Esc` (`R-U1.13`..`R-U1.18`):** `s19_app/tui/command_palette_provider.py` *(new)*, `s19_app/tui/app/core.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/top_menu.py` (`4/4` SOURCE files).
4. **Inc 4 — Mode-Aware KeyBar, `? Help` Reconciliation, `]` Guard, Canon Fold & Real VTE Closeout (`R-U1.19`..`R-U1.24`):** `s19_app/tui/window_help.py`, `s19_app/tui/app/core.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/app/checks_diff.py` (`4/4` SOURCE files).
