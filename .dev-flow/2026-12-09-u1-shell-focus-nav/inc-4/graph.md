# Code-Wire delta — Batch U1 Inc 4 Mode-Aware KeyBar, ? Help Reconciliation & Compare Hub ] Guard

Stage E2 (E3 rulings `F1`–`F6` folded). Base `feat/u1-shell-focus-nav @ a45a0cf4a`. Source file budget: `4/4` (`s19_app/tui/window_help.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/app/compose_screens.py`, `s19_app/tui/app/core.py`).

**Shared DOM, KeyBar, Help & Law-Guard contracts preserved:**
- `S19TuiApp.BINDINGS`, `ENABLE_COMMAND_PALETTE = True`, `SCREEN_CONTAINER_IDS`, `_FOCUS_TARGETS`, and `R-RPT-HUB.8` (`_active_screen_key` stays in `SCREEN_CONTAINER_IDS` while `#screen_reports_hub` is visible) remain untouched.
- `WINDOW_KEYS` keeps exact 13-window parity (`SCREEN_CONTAINER_IDS | {"split_join"}`), while `SUBVIEW_KEYS` + `_SUBVIEW_OPEN_ACTIONS` in `window_help.py` provide live mode-aware Row 2 tokens/tags for `reports_hub`, `diff_a2l`, `diff_mac`, `diff_full_cal`, and `patch_cdfx` with zero hardcoded key labels (only `label="more"`) and zero raw `#RRGGBB` hex literals.
- Zero new `self.*` attributes added in `core.py`, `navigation.py`, or `compose_screens.py` (`TC-B100-09`).

## Nodes

window_help.global_tokens_and_workspace_keys
req: R-U1.18, R-U1.19, R-U1.23
in: GLOBAL_KEYS, WINDOW_KEYS["workspace"], global_tokens(app)
out: 7 curated global KeyTokens (no duplicate ^p palette) and 8 Workspace KeyEntries (no Shift-required U)
func: Remove the duplicate Binding(app.COMMAND_PALETTE_BINDING, "command_palette", "palette") append from global_tokens(app) so Row 1 renders exclusively the 7 GLOBAL_KEYS (^k Palette, ^d Density, ^l Load, ^s Save project, x Operations, ? Help, q Quit), fitting whole at 80x24 with 0 drops. Remove Shift-required KeyEntry("U", when="has_image") from WINDOW_KEYS["workspace"] while keeping U bound in frozen S19TuiApp.BINDINGS and reachable via #loaded_panel .loaded-unload-all ([U]) and Ctrl+K palette. Keep zero hardcoded label= literals beyond "more" and zero raw hex literals.
module: s19_app/tui/window_help.py
examples: (R-U1.18/1) 80x24 Row 1 paints all 7 globals with dropped == 0 and no ^p palette
examples: (R-U1.19/1) loaded Workspace Row 2 omits "U Unload all" while [U] and palette Unload all remain live

window_help.subview_keybar_tables_and_active_surface
req: R-U1.20, R-U1.23
in: SUBVIEW_KEYS, _SUBVIEW_OPEN_ACTIONS, resolve_subview_tokens, subview_tag, KeyBar._active_surface, KeyBar.row_tokens, KeyBar.run_token
out: live mode-aware Row 2 tag + clickable/enabled tokens for reports_hub, diff_a2l, diff_mac, diff_full_cal, patch_cdfx
func: Define SUBVIEW_KEYS (reports_hub: (KeyEntry("space", owner="#report_hub_panel"),), diff_a2l/diff_mac/diff_full_cal: (KeyEntry("k"),), patch_cdfx: ()) and _SUBVIEW_OPEN_ACTIONS mapping each surface to its EXTRA_PALETTE_ENTRIES action id (open_reports_hub, open_a2l_compare, open_mac_compare, open_full_cal_compare, open_cdfx_import) so every tag and key label resolves from live app metadata without label literals. Pre-resolve subviews in KeyBar.on_mount(). Add KeyBar._active_surface() checking visible #screen_reports_hub first, then diff sub-modes (getattr(self.app, "_diff_hub_mode", "images") in ("a2l", "mac", "full_cal")), then visible #cdfx_import_panel on patch, else _active_screen_key. Use _active_surface() in row_tokens("window") and run_token() so Reports Hub Row 2 shows "Reports Hub" + clickable "space Toggle selection" and Compare/CDFX sub-views hide stale parent keys.
module: s19_app/tui/window_help.py
examples: (R-U1.20/1) open Reports Hub from patch -> Row 2 shows "Reports Hub" + clickable "space Toggle selection"; switch diff to a2l/mac/full_cal -> Row 2 shows submode tag + "k Legend" without dead f/]/[ keys; open Import CDFX -> Row 2 shows "Import CDFX..." with no stale Patch keys

window_help.authored_sections_mac_issues_diff
req: R-U1.21
in: WINDOW_HELP_SECTIONS entries "mac", "issues", "diff"
out: 3 authored plain-prose WindowHelpScreen sections automatically mapped in HELP_KEY_WINDOW
func: Add authored plain-prose help sections for "mac" ("How to use MAC View"), "issues" ("How to use Issues Report"), and "diff" ("How to use Compare Hub") to WINDOW_HELP_SECTIONS, adhering strictly to zero stored step numbers, zero stale phrases, zero unopenable references, zero unacted backticked key tokens (specifically never backticking f, [, ], or esc in "diff" prose per E3 F4), zero duplicated "key — label" lines, and sufficient plain-prose depth so every section wraps to max_scroll_y >= 2 at 80x24 (E3 F4). HELP_KEY_WINDOW maps all three automatically to their live generated #window_help_keys blocks.
module: s19_app/tui/window_help.py
examples: (R-U1.21/1) open_window_help(app, key) for mac, issues, diff pushes WindowHelpScreen with non-empty plain-prose steps, live #window_help_keys block, and max_scroll_y >= 2 at 80x24

NavigationMixin._sync_top_menu_refresh_bindings
req: R-U1.20
in: NavigationMixin._sync_top_menu
out: immediate KeyBar repaint on sub-view / Reports Hub / Split-Join transitions
func: Inside _sync_top_menu(), after syncing #n1_menubar and #n1_dropdown, call self.refresh_bindings() (guarded on not self._load_tree_gone() inside try/except) so KeyBar._bindings_changed repaints Row 2 synchronously on every Compare Hub sub-mode switch, Patch CDFX toggle, Reports Hub open/close, and Split/Join open/close with zero polling timer even when focus is stationary.
module: s19_app/tui/app/navigation.py
examples: (R-U1.20/1) switch Compare Hub mode or open Reports Hub / Import CDFX with stationary focus -> #key_bar_window repaints within <= 3 pauses without timer

NavigationMixin.on_top_menu_bar_help_requested_per_window
req: R-U1.21
in: NavigationMixin._active_window_help_key and NavigationMixin.on_top_menu_bar_help_requested
out: pushes per-window WindowHelpScreen for active surface across all 14 surfaces
func: Add _active_window_help_key() returning "reports" when #screen_reports_hub is visible (not hidden), "split_join_export" when _active_screen_key == "split_join", else _active_screen_key if in WINDOW_HELP_SECTIONS, else None. In on_top_menu_bar_help_requested(), close any open dropdown, resolve help_key = self._active_window_help_key(), call open_window_help(self, help_key), and fall back to action_show_help_panel() only if help_key is None or declined. Leaves S19TuiApp.action_show_help_panel() untouched for global unfocused ? and KeyBar Row 1 ? Help clicks.
module: s19_app/tui/app/navigation.py
examples: (R-U1.21/1) click #n1_help on all 12 rail screens + split_join + reports_hub -> opens matching WindowHelpScreen with 0 HelpPanel mounted

NavigationMixin.on_key_diff_right_bracket_guard
req: R-U1.22, R-U1.23
in: NavigationMixin._diff_ab_panel_claims_bracket and NavigationMixin.on_key
out: suppresses ] (right_square_bracket) ejection on visible diff unless AbDiffPanel actively pages
func: Add helper _diff_ab_panel_claims_bracket() reading mode = getattr(self, "_diff_hub_mode", "images") or "images" (E3 F2.1: safe before lazy init) and returning True iff mode == "images", #ab_diff_panel is visible with region.area > 0, self.focused is inside #ab_diff_panel (self or descendant), and ab.check_action("page_window_down", ()) is True. In NavigationMixin.on_key inside the len(self.screen_stack) == 1 block, when event.key == "right_square_bracket" and self._active_screen_key == "diff" and self._is_layout_visible("#screen_diff") (E3 F2.2: ignores hidden diff under Reports Hub) and not isinstance(self.focused, (Input, TextArea)): if not self._diff_ab_panel_claims_bracket(), call event.stop(); event.prevent_default(); return. Preserves AbDiffPanel ] paging, ] typing in inputs, modal-stack ], Reports-Hub-over-Diff ], ] -> flow_execution on non-diff screens, Ctrl+K/Alt+4 -> Flow Execution from diff, and adds 0 self.* attributes.
module: s19_app/tui/app/navigation.py
examples: (R-U1.22/1) press ] on diff/a2l, diff/mac, diff/full_cal, or diff/images notice regime (80x24) -> stays on diff; press ] inside active #ab_diff_panel -> runs action_page_window_down; Ctrl+K / Alt+4 Flow Execution from diff -> opens flow_execution

compose_screens.window_section_mac_issues_diff
req: R-U1.21, R-U1.23
in: _compose_screen_issues, _compose_screen_diff, _compose_screen_mac
out: #screen_issues, #screen_diff, #screen_mac wrapped in WindowSection with unchanged IDs and classes
func: Replace outer Container(...) with WindowSection("issues", ...), WindowSection("diff", ...), and WindowSection("mac", ...) in _compose_screen_issues, _compose_screen_diff, and _compose_screen_mac (preserving exact widget IDs, classes, and child DOM) so pressing keyboard ? while focused inside MAC View, Issues Report, or Compare Hub opens its per-window WindowHelpScreen just like the other 9 rail screens. Adds 0 self.* attributes.
module: s19_app/tui/app/compose_screens.py
examples: (R-U1.21/1) focus a control inside #screen_mac, #screen_issues, or #screen_diff and press ? -> opens WindowHelpScreen("mac"|"issues"|"diff")

core.window_section_reports_hub
req: R-U1.21, R-U1.23
in: S19TuiApp.compose (#screen_reports_hub)
out: #screen_reports_hub wrapped in WindowSection("reports", ...)
func: Import WindowSection beside KeyBar in core.py and wrap ReportHubPanel() in WindowSection("reports", ReportHubPanel(), id="screen_reports_hub", classes="db-screen hidden") so pressing keyboard ? while focused inside Reports Hub opens WindowHelpScreen("reports") while preserving exact DOM ID, classes, and 0 new self.* attributes.
module: s19_app/tui/app/core.py
examples: (R-U1.21/1) open Reports Hub, focus #rpt_hub_table, press ? -> opens WindowHelpScreen("reports")
