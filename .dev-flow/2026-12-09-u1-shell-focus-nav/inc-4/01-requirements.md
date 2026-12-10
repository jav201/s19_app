# Inc 4 Requirements — Mode-Aware KeyBar, `? Help` Reconciliation & Compare Hub `]` Guard

- **Batch:** `2026-12-09-u1-shell-focus-nav`
- **Increment:** `inc-4`
- **User Stories:** `US-U1-4`
- **US-U1-4:** As an operator relying on the 2-row KeyBar and `? Help`, I want Row 1 to show curated non-duplicate globals fitting cleanly at `80×24`, Row 2 to drop Shift-required `U` on Workspace and dynamically match active sub-views (`Reports Hub`, `A2L Compare`, `MAC Compare`, `Full Cal Set Compare`, `Import CDFX`) without `]` ejecting out of Compare Hub, and both `? Help` in the menubar and `?` on any screen to open per-window `WindowHelpScreen` across all screens.
- **Target Source Files (`4/4`):**
  - `s19_app/tui/window_help.py`
  - `s19_app/tui/app/navigation.py`
  - `s19_app/tui/app/compose_screens.py`
  - `s19_app/tui/app/core.py`
- **Shared Interfaces & Contracts Preserved:**
  - `S19TuiApp.BINDINGS`, `S19TuiApp.ENABLE_COMMAND_PALETTE = True`, `SCREEN_CONTAINER_IDS`, `_FOCUS_TARGETS`, `TC-B100-09` session snapshot census (`0` new `self.*` attributes on `S19TuiApp` in `core.py` / `navigation.py` / `compose_screens.py`), `window_help.py` C-7 purity (zero raw `#RRGGBB` hex literals, zero hardcoded key labels beyond `"more"`, zero `app.py`/service imports), `WINDOW_KEYS` 13-key parity with `SCREEN_CONTAINER_IDS | {"split_join"}`, and `R-RPT-HUB.8` (`_active_screen_key` stays in `SCREEN_CONTAINER_IDS` while `#screen_reports_hub` is visible).
  - Registered legacy test updates under E0 Ruling R2, E3 Rulings F1/F6, and named supersession:
    1. `tests/test_b97_key_bar.py` (E0 Ruling R2, E3 F6): update `GLOBAL_TEXTS` / `GLOBAL_TEXTS_80` (7 curated globals, `"^p palette"` removed), `labels == ["more"]` + `SUBVIEW_KEYS` check in `test_tc_b97_66_table_stores_no_labels`, `rendered` sum `>= 14` (`test_tc_b97_66`), and Workspace Row 2 checks removing `"U Unload all"` (`test_tc_b97_69`, `test_tc_b97_70`, `test_at_b97_25`).
    2. `tests/test_nav_n1_cutover.py:158-168` (`test_r_nav_n1_10_menubar_help_and_dynamic_folder_chip_delegation`) and `tests/test_u1_inc2_focus_chrome.py:251-293` (`test_r_u1_8_1_top_menubar_buttons_non_focusable_and_clickable`, E3 F1): update `#n1_help` press assertions from raw `HelpPanel` to per-window `WindowHelpScreen("patch")` with `0` `HelpPanel`s.
    3. `tests/test_u1_inc3_palette_nav.py:1036-1058` (E3 F1 / E0 R2): align `WINDOW_KEYS` guard with 13-window parity (`set(WINDOW_KEYS) == set(SCREEN_CONTAINER_IDS) | {"split_join"}`).
    4. `tests/test_tui_diff_screen.py` (E3 F1): remove `"^p"` from `_B97_DIFF_BAR_KEYS`, and test stock `HelpPanel` via `action_show_help_panel()` / `app.set_focus(None)` in `test_at_b78_28`, `test_tc_b78_38`, and `test_tc_b78_39` now that `#screen_diff` is a `WindowSection`.
    5. `tests/test_tui_directionb.py` (E3 F1): remove `"^p"` from `_GLOBAL_FOOTER_KEYS`, and allowlist `"WindowSection"` + `"FullCalComparePanel"` in `_compose_screen_diff` (`test_tc028`).
    6. `tests/test_window_usage_help.py`, `tests/test_changes_file_notation_help.py`, and `tests/test_b101_help_legend_docs.py` (named supersession): extend `_ALL_SECTION_KEYS`/`_PINNED_STEP_COUNTS`, `_ALL_KEYS`, and `SECTION_KEYS`/`_SECTION_WINDOW` with `"mac"`, `"issues"`, `"diff"`; in `test_tc706_stock_help_panel_untouched` (and Inc 2 startup-focus `?` siblings `test_discoverability.py:67`, `test_help_toggle_and_a2l_panel.py:58`, `test_tui_check_editor.py:285`), call `app.set_focus(None)` before `?` so the no-window-focused stock `HelpPanel` contract stays non-vacuously tested.
    7. `tests/test_b101_reach_and_reports_escape.py:186-201` (`_toolkit_binding_actions`): recognize Textual's built-in `App.ENABLE_COMMAND_PALETTE` → `"command_palette"` toolkit binding (previously masked by the removed `window_help.py:1075` `"^p palette"` literal).
    8. `tests/test_id_registry.py`: bump measured `EXPECTED_SCANNED_TEST_FILES` `411 -> 412` for `tests/test_u1_inc4_keybar_help_bracket.py`.

## EARS Requirements

### R-U1.18 — Curated 7-token KeyBar Row 1 without duplicate `^p palette` fitting cleanly at `80×24`
- **Story:** `US-U1-4`
- **Pass threshold:** `3/3`
- **Negative control (`M18`):** Re-append `Binding(app.COMMAND_PALETTE_BINDING, "command_palette", "palette")` inside `global_tokens(app)` so `^p palette` duplicates `^k Palette` on Row 1 and overflows `80×24`.
- **Statement:** The system shall render KeyBar Row 1 exclusively from the 7 curated `GLOBAL_KEYS` (`^k Palette`, `^d Density`, `^l Load`, `^s Save project`, `x Operations`, `? Help`, `q Quit`), omitting the redundant `^p palette` token so all 7 globals fit whole on Row 1 at `80×24`, `118×54`, and `136×48` with zero dropped tokens and zero `? more` suffix.

### R-U1.19 — Remove Shift-required `U Unload all` from visible Workspace KeyBar Row 2
- **Story:** `US-U1-4`
- **Pass threshold:** `3/3`
- **Negative control (`M19`):** Keep `KeyEntry("U", when="has_image")` in `WINDOW_KEYS["workspace"]` so `U Unload all` still renders on Workspace Row 2.
- **Statement:** The system shall omit Shift-required `KeyEntry("U", when="has_image")` from visible `WINDOW_KEYS["workspace"]` while preserving `U` in frozen `S19TuiApp.BINDINGS`, the Loaded panel `[U]` button (`.loaded-unload-all`), and the unified `Ctrl+K`/`Ctrl+P` command palette, keeping `WINDOW_KEYS` strictly 1:1 with `SCREEN_CONTAINER_IDS | {"split_join"}`.

### R-U1.20 — Live mode-aware KeyBar Row 2 across `Reports Hub`, Compare Hub sub-modes, and `Import CDFX`
- **Story:** `US-U1-4`
- **Pass threshold:** `3/3`
- **Negative control (`M20a` / `M20b`):** (`M20a`) Omit subview detection in `KeyBar._active_surface()` so Row 2 shows stale `Patch Editor` / `A2B Diff` tokens on `Reports Hub`, `A2L`/`MAC`/`Full Cal` Compare, and `Import CDFX`; (`M20b`) omit `self.refresh_bindings()` inside `_sync_top_menu()` so Row 2 fails to repaint under stationary focus on sub-view switches.
- **Statement:** When `#screen_reports_hub` is visible, or `diff` is in `a2l`, `mac`, or `full_cal` mode, or `patch` has `#cdfx_import_panel` visible, the system shall resolve KeyBar Row 2's tag and live keys from `SUBVIEW_KEYS` / `_SUBVIEW_OPEN_ACTIONS` (deriving all tags from `EXTRA_PALETTE_ENTRIES` and all key labels from live `BINDINGS`, with `Reports Hub` exposing clickable `space Toggle selection` owned by `#report_hub_panel`, Compare Hub sub-modes exposing `k Legend` without dead `#ab_diff_panel` keys, and `Import CDFX` hiding stale Patch keys) and repaint Row 2 immediately via `refresh_bindings()` on every transition without mutating `_active_screen_key` on `Reports Hub`.

### R-U1.21 — Per-window `WindowHelpScreen` across all 14 surfaces via TopMenuBar `? Help` and focused `?`
- **Story:** `US-U1-4`
- **Pass threshold:** `3/3`
- **Negative control (`M21a` / `M21b`):** (`M21a`) Leave `on_top_menu_bar_help_requested` delegating to raw `action_show_help_panel()` so clicking `#n1_help` opens generic `HelpPanel` instead of `WindowHelpScreen`; (`M21b`) omit `"mac"`, `"issues"`, or `"diff"` from `WINDOW_HELP_SECTIONS` or omit `WindowSection` on `#screen_mac`/`#screen_issues`/`#screen_diff`/`#screen_reports_hub`.
- **Statement:** The system shall provide authored plain-prose sections in `WINDOW_HELP_SECTIONS` (mapped in `HELP_KEY_WINDOW` to their live generated `#window_help_keys` block and wrapping to `max_scroll_y >= 2` at `80×24` per E3 F4) for `"mac"`, `"issues"`, and `"diff"` in addition to the existing 12 sections, wrap `#screen_mac`, `#screen_issues`, `#screen_diff`, and `#screen_reports_hub` in `WindowSection`, and route TopMenuBar `? Help` (`#n1_help` → `on_top_menu_bar_help_requested`) to `open_window_help()` for the active surface (`"reports"` when `#screen_reports_hub` is visible, `"split_join_export"` on `split_join`, else `_active_screen_key`) so both clicking `#n1_help` and pressing `?` while focused open the active screen's `WindowHelpScreen` across all 14 surfaces while keeping global `action_show_help_panel()` intact for no-window-focused `?` and KeyBar Row 1 `? Help` clicks.

### R-U1.22 — Guard `]` (`right_square_bracket`) from ejecting out of visible Compare Hub (`diff`)
- **Story:** `US-U1-4`
- **Pass threshold:** `3/3`
- **Negative control (`M22a` / `M22b`):** (`M22a`) Drop the `right_square_bracket` guard in `NavigationMixin.on_key` so pressing `]` on Compare Hub (`a2l`/`mac`/`full_cal` or `images` outside active `#ab_diff_panel` or in `diff-notice` regime) ejects to `flow_execution`; (`M22b`) block `]` unconditionally on `diff` so active `#ab_diff_panel`'s own `page_window_down` stops working or block `show_screen('flow_execution')` so `Ctrl+K` / `Alt+4` fails from `diff`.
- **Statement:** While `self._active_screen_key == "diff"` and `#screen_diff` is visible (not hidden under `#screen_reports_hub`, E3 F2) on the default screen (`len(screen_stack) == 1`) and focus is not inside an `Input` or `TextArea`, when the operator presses `right_square_bracket` (`]`), the system shall allow `#ab_diff_panel` to execute `page_window_down` whenever `(getattr(self, "_diff_hub_mode", "images") or "images") == "images"` and focus is inside `#ab_diff_panel` with `check_action("page_window_down", ()) is True`, and otherwise stop and prevent default on the event so `]` never ejects Compare Hub into `flow_execution`, while preserving `]` typing inside inputs, modal-stack `]` delivery, Reports-Hub-over-Diff behavior, `]` opening `flow_execution` on non-`diff` screens, and `Ctrl+K` / `Alt+4` opening `Flow Execution` from `diff`.

### R-U1.23 — Law-guard preservation (`TC-B100-09`, frozen `BINDINGS`/`SCREEN_CONTAINER_IDS`/`_FOCUS_TARGETS`, C-7/zero-hex `window_help.py`)
- **Story:** `US-U1-4`
- **Pass threshold:** `3/3`
- **Negative control (`M23`):** Inject a new `self.*` assignment in `navigation.py` or a raw `#RRGGBB` literal / hardcoded key `label=` literal in `window_help.py`.
- **Statement:** The system shall introduce zero new `self.*` attributes across `core.py`, `navigation.py`, and `compose_screens.py` relative to Inc 3 (`a45a0cf4a`, `TC-B100-09`), preserve `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `_FOCUS_TARGETS`, and `ENABLE_COMMAND_PALETTE = True` unchanged, keep `window_help.py` free of `s19_app.tui.app`/service imports, raw `#RRGGBB` hex literals, and hardcoded `label=` literals beyond `"more"` (with `SUBVIEW_KEYS` storing only valid keys/selectors/conditions), and pass `tui_lint.py` with zero new errors or warnings across all 4 modified source files.
