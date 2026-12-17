# Increment plan

Commission (operator, 2026-12-16): TUI Design 0.8.0 Revamp — Batch 1 (Shell, Tokens & Theme Foundation) on `s19_app` (`main @ 4d9bef86e`), executing operator-approved Option A (supersede legacy `styles.tcss` byte-prefix locks with a semantic token and rendered-color parity guard), Decision 1a (register canonical `calm-dark` Textual `Theme` in B1-Inc 1; add mirrored `calm-light` and `calm-hc` AAA toggle once B3 clears remaining hardcoded dark hexes), and Upgrade U1 (fast pytest `tui_lint` and `tui_audit` regression guard).

Facts at E0:
- Measured `tui-design 0.8.0` (`99c1712`) baseline on `main @ 4d9bef86e`: `tui_lint.py --strict` reports 0 errors and 143 `TUI-COL-04` warnings across 4 files, of which 61 are in `s19_app/tui/styles.tcss`; `tui_audit.py --sizes 80x24,120x34 --strict` reports 18 `TUI-RUN-GEO-01` errors (9 async-mounted `Static` children of `LoadedArtifactsPanel` at `0x0` when `settle=0.05s`).
- Live captures (`tui-b1-shell-eval.html`, `80x24` and `120x34`) confirmed 6 shell defects: `B1-F1` in-flow `#command_palette` (`h=17`) pushing `TopMenuBar` to row 18 with a 3-row input and no shortcut/group hints; `B1-F2` `TopMenuDropdown` stale `"7 reports"` count (actual `REPORT_HUB_IDS = 9`), missing `]` on Flow Execution, and ragged centered buttons; `B1-F3` `LoadedArtifactsPanel` async `0x0` mount race, hardcoded `S19` label for Intel HEX, and 2-row narrow clip hiding `MAC`/`A2L`/`unload all`; `B1-F4` `WindowUsageHelpScreen` printing raw markdown backticks, burying `#window_help_keys` below the `80x24` fold, and shadowing Textual's full keymap `HelpPanel`; `B1-F5` 61 raw hexes in `styles.tcss`, stock Textual `#0178d4` cursor CR `1.42:1`, and two WCAG AA failures (`#6b7280` CR `3.58` and `$crc-family #c9562b` CR `4.00`); `B1-F6` duplicate `?` hints on 80x24.
- Frozen core engines (`s19_app/core.py`, `hexfile.py`, `range_index.py`, `validation/`, `tui/a2l.py`, `tui/mac.py`, `tui/color_policy.py`), `S19TuiApp.BINDINGS` count (42), `SCREEN_CONTAINER_IDS`, `OsClipboardInput`/`CappedTextArea` census (`72`/`9`), and `28`-dialog reachability census remain intact.
- Requirement IDs use fresh `R-TB1.*` and `US-TB1-*` namespaces (verified unused in `REQUIREMENTS.md`). Each increment touches at most 3 source files.

| Increment | Stories | Scope | Order | Shared interfaces |
|---|---|---|---|---|
| inc-1 | US-TB1-1, US-TB1-2 | Register canonical `CALM_DARK_THEME` in `S19TuiApp.__init__` (`core.py`), lift WCAG AA token contrast (`insight_style.py` `CRC_FAMILY` `#e56a38` and `$text-muted` replacing `#6b7280`), tokenize all 61 raw hexes and style Calm Dark cursor/highlight/placeholder globally in `styles.tcss`, replace the 10 legacy byte-prefix locks with a semantic token and rendered-color parity guard, and add the U1 `tui_lint`/`tui_audit` pytest guard | 1 | `CALM_DARK_THEME`, `styles.tcss` canonical `$` token layer |
| inc-2 | US-TB1-3, US-TB1-4 | Float `#command_palette` on an overlay layer with a `compact=True` 1-row input, right-aligned shortcut keys, group labels, and self-entry exclusion (`navigation.py`, `styles.tcss`), and upgrade `TopMenuDropdown` to flush-left/right-key alignment, live canonical report count (`9 reports`), and Flow Execution `]` shortcut (`top_menu.py`) | 2 | `CommandBar.set_entries`, `TopMenuDropdown` row formatter |
| inc-3 | US-TB1-5, US-TB1-6 | Mount `LoadedArtifactsPanel` slots synchronously in `compose()` (fixing 18 `TUI-RUN-GEO-01` errors), show the real `HEX` vs `S19` slot label, and render a 2x2 compact narrow layout keeping all 4 slots visible at `80x24` (`loaded_artifacts.py`, `styles.tcss`), and upgrade `WindowUsageHelpScreen` with styled key badges (zero raw backticks), compact 1-row action bar, and 1-key toggle to the full live keymap (`window_help.py`) | 3 | none |

## User stories

**US-TB1-1.** As an operator working long calibration sessions, I want every stylesheet color, cursor highlight, and input placeholder to resolve through one canonical Calm Dark Textual `Theme` and WCAG AA compliant token layer with zero raw hex literals, so that every surface stays readable and ready for mirrored Light and High-Contrast themes.

**US-TB1-2.** As a maintainer evolving the TUI across batches, I want the legacy `styles.tcss` byte-prefix locks replaced by a semantic rendered-color parity guard plus a fast `tui_lint` and `tui_audit` pytest gate, so that token refactors stay safe while visual regressions fail fast.

**US-TB1-3.** As a keyboard-first operator, I want `Ctrl+K` / `Ctrl+P` to open a compact floating Command Palette overlay that keeps the top menubar in place and shows each command's shortcut key and group without listing itself, so that I can find and invoke any action cleanly even at `80x24`.

**US-TB1-4.** As an operator navigating 14 workbench views, I want `TopMenuDropdown` rows aligned cleanly with left-justified labels, right-aligned shortcut hints (including `]` on Flow Execution), and the true live Reports Hub count (`9 reports`), so that menu navigation is accurate and scannable at a glance.

**US-TB1-5.** As an operator launching the app at `80x24` or `120x34`, I want `LoadedArtifactsPanel` to render immediately with zero `0x0` layout flashes, label Intel HEX files as `HEX` instead of `S19`, and keep all four artifact slots (`PROJ`, `S19`/`HEX`, `MAC`, `A2L`) visible at `80x24`, so that loaded context is never hidden or misleading.

**US-TB1-6.** As an operator pressing `?` on any screen, I want the help modal to render clean styled key badges instead of raw backticks, fit comfortably inside `80x24`, and provide a 1-key path to the full live keymap, so that every screen action and global shortcut is discoverable without cluttering the footer.
