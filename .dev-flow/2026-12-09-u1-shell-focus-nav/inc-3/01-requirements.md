# Inc 3 Requirements — Unified Palette (`Ctrl+K`/`Ctrl+P`), N1 Menu Reconciliation, `Reports Hub` `Esc` & Search-`Esc` Focus Return

- **Batch:** `2026-12-09-u1-shell-focus-nav`
- **Increment:** `inc-3`
- **User Stories:** `US-U1-2`, `US-U1-3`
- **US-U1-2 (closure):** Return live visible focus when pressing `Esc` from Search/Go-to inputs (`_FIND_GOTO_INPUT_IDS`), retiring Inc 1's temporary `S19TuiApp.on_key` pre-hook into `NavigationMixin.on_key`.
- **US-U1-3:** As an operator switching across 12+ screens and sub-views (`Full Cal Set Compare`, `A2L/MAC Compare`, `Import CDFX`, `Reports Hub`, `Split/Join`, `Operations`, `Viewer settings`), I want one unified fuzzy palette on `Ctrl+K` / `Ctrl+P` (Design B — operator-selected upgrade of `CommandBar` keeping `OsClipboardInput` and Windows/Linux OS clipboard support) with `Down`/`Up` navigation, `Esc` dismiss, honest empty state, reconciled N1 dropdown entries, and `Reports Hub` closing cleanly on `Esc` with accurate breadcrumbs.
- **Target Source Files (`4/4`):**
  - `s19_app/tui/command_bar.py`
  - `s19_app/tui/app/core.py`
  - `s19_app/tui/app/navigation.py`
  - `s19_app/tui/top_menu.py`
- **Shared Interfaces & Contracts Preserved:**
  - `S19TuiApp.BINDINGS`, `S19TuiApp.ENABLE_COMMAND_PALETTE = True` (F11), `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `_FOCUS_TARGETS`, `TC-B100-09` session snapshot census (`0` new `self.*` attributes on `S19TuiApp`), `CommandBar` presentational purity (`#command_palette` direct child of `CommandBar`, `#palette_input` `OsClipboardInput`, no engine/service imports, AST-clean method/log guards per F8), `top_menu.py` C-7/C-17 purity, and `R-RPT-HUB.8` (`_active_screen_key` remains in `SCREEN_CONTAINER_IDS` while `#screen_reports_hub` is visible).
  - Registered legacy test updates under E0 Ruling R1 (Design B) and E3 Rulings F1/F10:
    1. `tests/test_tui_commandbar.py`: `test_at_b78_07_escape_releases_a_focused_input` (`palette_after is True` -> `palette_after is False`), `test_at_b78_03` (`live_deltas` +3 Compare actions without regenerating the frozen 38-row artifact), and `test_tc007_palette_lists_every_bindings_action` (`extra` set +3 Compare actions).
    2. `tests/test_top_menu.py`: `test_r_nav_n1_4_floating_dropdown_zero_reflow_and_repeated_group_switching` (`seen_visible` lists updated for `work` +`n1_act_operations`/`n1_act_viewer_settings`, `calibrate` +`n1_act_split_join`, `flows` +`n1_act_reports_hub`).
    3. `tests/test_b100_load_dialog.py:1172-1194` (`test_tc_b100_41_priority_keys_are_inert_while_the_dialog_is_open`), `tests/test_b100_save_dialog.py:1872-1906` (`test_tc_b100_49_priority_keys_are_inert_while_the_dialog_is_open`), and `tests/test_b100_load_question.py:1195-1206` (`test_tc_b100_45_priority_keys_are_inert_under_the_question`): assert `ctrl+p` stays inert over the active modal (`len(screen_stack) == 2`, `palette_is_open is False`), then push a 3rd modal (`app.action_show_legend()`) to preserve the non-vacuous S9b-1 depth-3 `ctrl+s`/`ctrl+l` guard.
    4. `tests/test_u1_inc1_shell_chrome.py:462` (`test_r_u1_3_escape_precedence`): update `foc_find is None` to visible live focus (`foc_find is not None and foc_find.id not in app._FIND_GOTO_INPUT_IDS and foc_find.region.area > 0`).
    5. `tests/test_id_registry.py`: bump measured `EXPECTED_SCANNED_TEST_FILES` `410 -> 411` for `tests/test_u1_inc3_palette_nav.py`.

## EARS Requirements

### R-U1.12 — Unified single palette on `Ctrl+K` and `Ctrl+P` without pushing Textual's empty 2nd palette
- **Story:** `US-U1-3`
- **Pass threshold:** `3/3`
- **Negative control (`M12`):** Remove `S19TuiApp.action_command_palette` override so `ctrl+p` pushes Textual's stock `CommandPalette` screen instead of opening `#command_palette`.
- **Statement:** When the operator presses `ctrl+k` or `ctrl+p` on the default screen (with no modal screen active), the system shall open the single unified `#command_palette` (`CommandBar`) and focus `#palette_input` (`OsClipboardInput`), never pushing Textual's stock `CommandPalette` modal screen, while remaining inert whenever a modal screen (`len(screen_stack) > 1`, including `LoadDialog`, `ConfirmQuestionScreen`, and `SaveProjectScreen`) is active.

### R-U1.13 — `CommandBar` fuzzy filtering, `Down`/`Up` navigation, `Esc` dismiss & honest empty state
- **Story:** `US-U1-3`
- **Pass threshold:** `3/3`
- **Negative control (`M13a` / `M13b`):** (`M13a`) Drop `escape` handling in `CommandBar` so `palette_is_open` stays `True` after `escape`; (`M13b`) drop `down`/`up` navigation or empty-state row in `CommandBar` so `down` fails to advance highlight or zero matches paints a blank list.
- **Statement:** While `#command_palette` is open, the system shall rank matching commands via fuzzy matching (`textual.fuzzy.Matcher`, prioritizing exact/substring matches first), move list highlight on `down` and `up` keys from `#palette_input` or `#palette_list` with `enter` dispatching the highlighted command, paint a non-dispatchable `"No matching commands"` notice when zero commands match, and close `#command_palette` on `escape` while posting `CommandBar.PaletteDismissed` so focus returns to a visible widget on the active screen without collapsing `#status_log_drawer` or `#screen_reports_hub`.

### R-U1.14 — Pairwise-distinct palette labels and Compare Hub palette commands
- **Story:** `US-U1-3`
- **Pass threshold:** `3/3`
- **Negative control (`M14a` / `M14b`):** (`M14a`) Leave duplicate `"Page+"` / `"Page-"` labels in `_build_palette_entries()`; (`M14b`) omit Compare Hub actions (`open_full_cal_compare`, `open_a2l_compare`, `open_mac_compare`) from `EXTRA_PALETTE_ENTRIES`.
- **Statement:** The system shall build `#command_palette` entries with pairwise-distinct visible labels (disambiguating `page_down_context` / `page_up_context` as `"Page+ (PgDn)"` / `"Page- (PgUp)"` while keeping all 38 frozen action IDs in order) and expose `"Full Cal Set Compare"` (`open_full_cal_compare`), `"A2L Compare"` (`open_a2l_compare`), and `"MAC Compare"` (`open_mac_compare`) in `EXTRA_PALETTE_ENTRIES`, each activating `diff` in its target Compare Hub mode and syncing `#n1_crumb`.

### R-U1.15 — Reconciled N1 dropdown actions (`Reports Hub`, `Split / Join`, `Operations`, `Viewer settings`)
- **Story:** `US-U1-3`
- **Pass threshold:** `3/3`
- **Negative control (`M15`):** Omit any of `reports_hub`, `split_join`, `operations`, or `viewer_settings` from `NAV_GROUP_ACTIONS` or leave `on_top_dropdown_action_selected` unhandled for them.
- **Statement:** The system shall expose `reports_hub` (`"Reports Hub"` in `flows`), `split_join` (`"Split / Join"` in `calibrate`), `operations` (`"Operations"` in `work`), and `viewer_settings` (`"Viewer settings"` in `work`) in `top_menu.NAV_GROUP_ACTIONS` with 1-cell glyphs while keeping `NAV_GROUPS` strictly 1:1 with `SCREEN_CONTAINER_IDS`, and route each `TopDropdown.ActionSelected` event to its live surface (`action_open_reports_hub`, `action_open_split_join_export`, `action_operations_view`, `action_open_settings_menu`).

### R-U1.16 — `Reports Hub` `Esc` dismissal & live N1 breadcrumbs on `Reports Hub` and `Split / Join / Export`
- **Story:** `US-U1-3`
- **Pass threshold:** `3/3`
- **Negative control (`M16a` / `M16b`):** (`M16a`) Omit `#screen_reports_hub` handling in `S19TuiApp.key_escape` so `escape` leaves `#screen_reports_hub` open; (`M16b`) omit `_sync_top_menu` / breadcrumb resolution for `#screen_reports_hub` or `split_join` so `#n1_crumb` stays frozen on the prior screen.
- **Statement:** While `#screen_reports_hub` is visible, the system shall display `"Reports Hub"` in `#n1_crumb` (preserving `_active_screen_key` in `SCREEN_CONTAINER_IDS` per `R-RPT-HUB.8`) and, when the operator presses `escape` with no higher-precedence modal, open `#command_palette`, open `#n1_dropdown`, or widget `Escape` binding claiming the key, close `#screen_reports_hub` back to the prior rail screen with restored `#n1_crumb` and visible focus (leaving `#status_log_drawer` untouched); opening `#screen_split_join` shall likewise display `"Split / Join / Export"` in `#n1_crumb` and restore the prior breadcrumb on close.

### R-U1.17 — `Esc` from Search (`_FIND_GOTO_INPUT_IDS`) returns live visible focus & law-guard preservation
- **Story:** `US-U1-2`
- **Pass threshold:** `3/3`
- **Negative control (`M17a` / `M17b`):** (`M17a`) Blur to `None` instead of focusing the active window's live target on `escape` in `_FIND_GOTO_INPUT_IDS`; (`M17b`) omit `event.prevent_default()` in `NavigationMixin.on_key` so `escape` in `#search_input` cascades into `key_escape` and collapses `#status_log_drawer`.
- **Statement:** When the operator presses `escape` while an input in `_FIND_GOTO_INPUT_IDS` holds focus on the default screen (with no active modal, open `#command_palette`, or open `#n1_dropdown`), the system shall move focus off that input onto the active screen's visible live focus target (`app.focused is not None`, `region.area > 0`, `id not in _FIND_GOTO_INPUT_IDS`) via `NavigationMixin.on_key` (retiring Inc 1's temporary `S19TuiApp.on_key` pre-hook) without cascading into `key_escape`, while introducing zero new `self.*` attributes in `core.py` or `navigation.py` (`TC-B100-09`), preserving `S19TuiApp.BINDINGS` / `SCREEN_CONTAINER_IDS` / `WINDOW_KEYS`, and keeping `command_bar.py` and `top_menu.py` C-7 pure.
