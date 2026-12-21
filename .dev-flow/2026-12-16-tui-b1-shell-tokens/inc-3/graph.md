# TUI Design 0.8.0 Batch 1, increment 3 graph

The prototype is this graph only, written as the differences from Inc 2 (`2b9886dca`), updated for E3 findings F-1 through F-6. Three source files are touched: `s19_app/tui/screens_directionb/loaded_artifacts.py`, `s19_app/tui/window_help.py`, and `s19_app/tui/styles.tcss`. Shared interfaces exported: none (leaf shell polish). CSS constraint: `styles.tcss` modifies ONLY non-color properties on one existing rule (`#workspace_body.width-narrow #loaded_slots`: `layout: grid; grid-size: 2; grid-rows: 1; grid-gutter: 0 1; height: 2; overflow-y: auto;`) with 0 new CSS rules and 0 new color declarations so `CANONICAL_COLOR_TABLE_SHA256` and all `inc-1` color guards stay untouched. C-7 purity constraint: `loaded_artifacts.py` and `window_help.py` keep zero raw `#rrggbb` hex literals and zero `app`/`services` imports; `GLOBAL_KEYS`, `WINDOW_KEYS`, `WINDOW_GO_KEYS`, `SUBVIEW_KEYS`, `WINDOW_HELP_SECTIONS`, and plain `section_body_text()` stay verbatim unchanged. Standing-test contract plan (F-1, F-3): amend 4 standing assertions cleanly: (1) `tests/test_window_usage_help.py:450` compares `str(body.content) == format_window_help_body(window_key).plain` (keeping `body._render_markup is False` and avoiding `Text == str`); (2) `tests/test_b97_key_bar.py:260` compares `body == wh.format_window_help_body(key).plain`; (3) `tests/test_b101_help_legend_docs.py:462-480` keeps `COPY.FLOW_STEPS` and `COPY.REWRITTEN_SECTIONS[key]` as the independent oracle and strips inline backticks independently in the test helper (`re.sub(r"`([^`\n]+)`", r"\1", expected)`) rather than calling `format_window_help_body`; (4) `tests/test_window_usage_help.py:837-849` enforces full scroll offsets on every overflowing section (`max_y > 0`, asserting at least `len(WINDOW_HELP_SECTIONS) - 1` sections overflow at `80x24`) and asserts `on_open and still_close and closed and ys["last_painted"]` for any section that fits cleanly without scrolling (`"map"` now fits inside the +2 rows reclaimed by compact buttons).

## Nodes

LoadedArtifactsPanel.compose
req: R-TB1.13, R-TB1.15
in: LoadedArtifactsPanel self
out: ComposeResult widgets
func: yields `Label("Loaded", id="loaded_title", markup=False)` and `Container(*rows, id="loaded_slots")` synchronously populated with the 5 initial all-absent direct `Horizontal` rows (`_build_project_row(self._PROJECT_ABSENT)`, the 3 `_build_slot_row(artifact, kind, False, "", "")` rows from `_SLOTS`, and `_build_unload_all_row(False)`) without touching `self.app`, so every displayed startup `Static` has positive layout area (`width > 0` and `height > 0`) at `t=0` / `settle=0.05s` across `80x24` and `120x34` with 0 `TUI-RUN-GEO-01` defects; paired with `#workspace_body.width-narrow #loaded_slots { layout: grid; grid-size: 2; grid-rows: 1; grid-gutter: 0 1; height: 2; overflow-y: auto; }` in `styles.tcss` so all 4 slots (`PROJ`, `S19`/`HEX`, `MAC`, `A2L`) render simultaneously inside 2 rows at `80x24` while remaining direct `Horizontal` children of `#loaded_slots`
examples: (T-18) mount `S19TuiApp` at `80x24` and `120x34` with `settle=0.05s` -> 0 displayed widgets have `width <= 0` or `height <= 0` (verified by self-contained in-repo startup geometry guard + `tui_audit.py --sizes 80x24,120x34 --strict`), and at `80x24` all 4 slots (`PROJ`, `S19`, `MAC`, `A2L`) sit inside `#loaded_slots` rows `y=0..1` with `height == 2` and positive workspace pane height below
module: s19_app/tui/screens_directionb/loaded_artifacts.py

LoadedArtifactsPanel.on_mount
req: R-TB1.13
in: LoadedArtifactsPanel self
out: None
func: avoids redundant async `remove_children()` + `mount()` churn on empty startup because `compose()` already mounted the 5 all-absent rows synchronously; only calls `self.render_slots(None)` if a pre-populated A2L-only session (`getattr(self.app, "current_a2l_path", None) is not None`) is already present on mount
examples: (T-19) default app mount does not recreate `#loaded_slots` children asynchronously, preserving synchronous `region.width > 0` and `region.height > 0` at `settle=0.05s`
module: s19_app/tui/screens_directionb/loaded_artifacts.py

LoadedArtifactsPanel._slot_kind
req: R-TB1.14
in: LoadedArtifactsPanel self; Optional[LoadedFile] loaded; str artifact; str default_kind
out: str display_kind
func: returns `"HEX"` when `artifact == "primary"` and `loaded is not None` and `getattr(loaded, "file_type", None) == "hex"` and `bool(getattr(loaded, "ranges", None))`, otherwise returns `default_kind` (`"S19"`, `"MAC"`, `"A2L"`), leaving class constant `_SLOTS` intact
examples: (T-20) `_slot_kind(hex_loaded, "primary", "S19") == "HEX"`, `_slot_kind(s19_loaded, "primary", "S19") == "S19"`, `_slot_kind(None, "primary", "S19") == "S19"`, `_slot_kind(hex_loaded, "mac", "MAC") == "MAC"`
module: s19_app/tui/screens_directionb/loaded_artifacts.py

LoadedArtifactsPanel.render_slots
req: R-TB1.13, R-TB1.14
in: LoadedArtifactsPanel self; Optional[LoadedFile] loaded; str project = _PROJECT_ABSENT
out: None
func: computes an equality snapshot key `(project, ((artifact, display_kind, present, name, summary), ...), loaded is not None)` and skips redundant teardown/remount when `#loaded_slots` already holds the identical 5 rows (preventing `S19TuiApp.on_mount -> update_project_labels -> _refresh_loaded_panel` from re-introducing async `0x0` churn on empty startup); otherwise rebuilds the 5 direct `Horizontal` children of `#loaded_slots` (project row + 3 artifact slots + unload-all footer) using `self._slot_kind(loaded, artifact, kind)` for each slot's `.loaded-kind` cell, keeping exact 3 positional `.loaded-detail` cells (`[primary, mac, a2l]`) and `.loaded-project-detail` separate
examples: (T-21) loading an Intel `.hex` file updates `#loaded_slots` primary `.loaded-kind` to `"HEX"` while `panel.query(".loaded-detail")` returns exactly 3 cells and `app.query("#loaded_slots > Horizontal")` returns 5 direct rows; loading `.s19` or unloading restores `"S19"`
module: s19_app/tui/screens_directionb/loaded_artifacts.py

format_help_markdown_text
req: R-TB1.16
in: str raw; Optional[Style] badge_style = None; Optional[Style] code_style = None
out: Text rendered
func: pure C-7/C-17 formatter (F-4; zero raw hexes, never calls `Text.from_markup`) that normalizes `\r\n` -> `\n`, removes 7-bit/8-bit OSC (`(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)`) and 7-bit/8-bit CSI (`(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]`), then filters all C0/DEL/C1 controls (`< 32`, `127`, `0x80..0x9f`) preserving only `\n` and `\t`; parses fenced blocks first via `re.compile(r"(?m)^[ \t]*```[^\n]*\n(.*?)\n[ \t]*```[ \t]*$", re.DOTALL)` stripping fence markers and styling body with `code_style or Style()` (leaving any backticks inside fences verbatim); outside fences parses inline `` `([^`\n]+)` `` spans via `Text.append(token, badge_style or Style(bold=True))` stripping only the literal inline backtick delimiters while appending surrounding text (and unclosed backticks) literally so Rich markup like `[bold red]PWN[/]` never executes as styles
examples: (T-22) `format_help_markdown_text("Load (`^L`) and [bold red]PWN[/]\x1b[31m\x9d0;t\x07\x1b]8;;u\x9c\x9b2J\r\n")` -> plain text `"Load (^L) and [bold red]PWN[/]\n"` with 0 backticks, 0 ANSI/8-bit-OSC/8-bit-ST/CSI leaks, styled `"^L"` span, and 0 red spans
module: s19_app/tui/window_help.py

format_window_help_body
req: R-TB1.16
in: str window_key; Optional[Style] badge_style = None; Optional[Style] code_style = None
out: Text rendered
func: delegates to `format_help_markdown_text(section_body_text(window_key), badge_style=badge_style, code_style=code_style)`, leaving `WINDOW_HELP_SECTIONS` and plain `section_body_text(window_key)` 100% verbatim unchanged
examples: (T-23) for all 15 keys in `WINDOW_HELP_SECTIONS`, `format_window_help_body(key).plain` contains zero literal backticks `` ` ``, preserves all numbered steps and JSON example lines in `changes_file_notation`, and carries styled spans for every section that had inline backtick tokens
module: s19_app/tui/window_help.py

format_window_keys_text
req: R-TB1.16
in: str raw; Optional[Style] badge_style = None
out: Text rendered
func: pure C-7/C-17 formatter (F-4) for `#window_help_keys` that normalizes `\r\n` -> `\n` and applies the same 7-bit/8-bit OSC + CSI + C0/DEL/C1 scrubber (preserving `\n` only) and on each `key — label` line styles the leading `key` token with `badge_style or Style(bold=True)` and appends `" — " + label` literally so `rendered.plain == raw` character-for-character for clean key lines while keys stand out visually
examples: (T-24) `format_window_keys_text("k — Legend\n/ — Find")` -> `.plain == "k — Legend\n/ — Find"` with bold/badge spans on `"k"` and `"/"`
module: s19_app/tui/window_help.py

WindowHelpScreen.compose
req: R-TB1.16, R-TB1.17
in: WindowHelpScreen self
out: ComposeResult widgets
func: resolves live theme badge colors from `getattr(self.app, "theme_variables", None) or {}` (`color=fg or None, bgcolor=bg or None` guarding bare `App` where Calm Dark keys may be absent — F-5: `footer-key-foreground` / `accent` on `bg-base` for `badge_style` yielding CR 11.54:1 AAA, `accent-calm` / `accent` for `code_style` yielding CR 8.01:1 AAA, zero hardcoded hexes in `window_help.py`), renders `#window_help_body` via `Static(format_window_help_body(self.section_key, badge_style=..., code_style=...), id="window_help_body", markup=False)` and `#window_help_keys` via `Static(format_window_keys_text(keys_text, badge_style=...), id="window_help_keys", markup=False)`, and builds `#window_help_buttons` with positional string arguments (NEVER `label=` — AST-banned by `test_tc_b97_66_table_stores_no_labels`, F-5) and mount order `#window_help_all_keys` BEFORE `#window_help_close` (preserving 1-`tab` focus wrap from `#window_help_close` -> `#window_help_scroll`, F-5): `Button("All keys  F1", id="window_help_all_keys", compact=True)` followed by `Button("Close  esc", id="window_help_close", classes="modal-confirm", compact=True)` (keeping `#window_help_close` initial focus in `on_mount`)
examples: (T-25) open `WindowHelpScreen` on `"patch"` and `"workspace"` at `80x24` and `120x34` -> `#window_help_body` paints zero raw backticks with `markup=False`, `#window_help_all_keys.region.height == 1`, `#window_help_close.region.height == 1`, `#window_help_close` holds initial focus and paints `["Close", "esc"]`, pressing `tab` wraps focus straight to `#window_help_scroll`, and 0 widgets clip OOB
module: s19_app/tui/window_help.py

WindowHelpScreen.action_open_all_keys
req: R-TB1.17
in: WindowHelpScreen self
out: None
func: bound to `Binding("f1", "open_all_keys", "All keys", show=False)` on `WindowHelpScreen`; captures `app = self.app`, dismisses the modal via `self.dismiss(None)`, and schedules `app.call_after_refresh` to check `app.screen.query("HelpPanel")` (NOT `app.query("HelpPanel")`, which returns `[]` on `ModalScreen` like `ReportViewerScreen` — F-2): if `HelpPanel` is already mounted on `app.screen`, calls `app.action_hide_help_panel()`, else calls `app.action_show_help_panel()`, toggling Textual's full live keymap panel cleanly on both main screens and `ReportViewerScreen` with zero `S19TuiApp.BINDINGS` changes
examples: (T-26) open `WindowHelpScreen("workspace")`, press `f1` (or click `#window_help_all_keys`) -> `WindowHelpScreen` dismisses and `app.screen.query("HelpPanel")` is non-empty; also verify on `ReportViewerScreen` (`t` -> `?` -> `f1` opens `HelpPanel`, then `?` -> `f1` closes it cleanly)
module: s19_app/tui/window_help.py

WindowHelpScreen.on_button_pressed
req: R-TB1.17
in: WindowHelpScreen self; Button.Pressed event
out: None
func: handles `#window_help_close` by dismissing `None` and `#window_help_all_keys` by delegating to `self.action_open_all_keys()`
examples: (T-27) pressing `#window_help_all_keys` dismisses `WindowHelpScreen` and mounts `HelpPanel`; pressing `#window_help_close` or `escape` dismisses without mounting `HelpPanel`
module: s19_app/tui/window_help.py

WindowSection.action_show_window_usage_help
req: R-TB1.17
in: WindowSection self
out: None
func: prevents a keyboard dead-end after `F1` opens `HelpPanel` on any rail screen (F-2): if `self.app.screen.query("HelpPanel")` is non-empty, calls `self.app.action_hide_help_panel()` and returns so `?` dismisses the full keymap panel in 1 key; otherwise calls `open_window_help(self.app, self._window_help_key)` as before
examples: (T-28) after `?` -> `f1` mounts `HelpPanel` on workspace while focus sits inside `#screen_workspace`, pressing `?` calls `action_hide_help_panel()` and leaves `app.screen.query("HelpPanel")` empty without pushing `WindowHelpScreen`
module: s19_app/tui/window_help.py
