# Inc 3 Requirements — Patch Editor V2 Ergonomics & Guided Empty A2L/MAC Tables (`UX-10`, `UX-15`)

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-3`
- **User Story:** `US-U2-3`
- **US-U2-3:** As a calibration engineer editing parameters in Patch Editor V2 or viewing empty A2L/MAC tables, I want `/` to focus `#patch_param_filter` (retiring stale `"Use the rail"` copy), immediate `Phys` sync on arrival, and concise guided empty-state hints on A2L & MAC tables.
- **Target Source Files (`4/4`):**
  - `s19_app/tui/app/navigation.py` *(LF)*
  - `s19_app/tui/screens_directionb/patch_editor/sheet.py` *(LF)*
  - `s19_app/tui/app/shared.py` *(preserve CRLF line endings)*
  - `s19_app/tui/app/compose_screens.py` *(LF)*
- **Shared Interfaces & Contracts Preserved:**
  - `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `_FOCUS_TARGETS`, `_FIND_GOTO_INPUTS`, `_FIND_GOTO_INPUT_IDS`, and `TC-B100-09` session census (`0` new `self.*` attributes on `S19TuiApp`) remain untouched.
  - `R-PE-DEF.39` (`#patch_sheet_input.value == ""` on unedited scalar/enum/bench rows, enabling `Enter` → type value → `Enter` staging without concatenation) and `TC-LIST-FLT-02` (`Esc` clears multi-item list paste in `#patch_param_filter`) remain intact.
  - `#a2l_tags_list.row_count == 0` and `#mac_records_list.row_count == 0` when empty; `#a2l_view` (`"No A2L loaded."`), `#a2l_tags_summary` (`"No A2L tags."` / `"No A2L tags match '...'."`), and `#mac_records_summary` (`"No MAC loaded."`) keep their exact existing strings; `_CopyRowTable.on_click` non-left click & `out_of_bounds` policy stays untouched.
  - Registered legacy test updates:
    1. `tests/test_tui_commandbar.py`: update `test_tc008_slash_focuses_find_from_every_screen` (`expected["patch"] = "patch_param_filter"`, E3 `R2`) and `test_at_b78_05_the_seven_non_owning_screens_notice_exactly_once` (`"patch"` routes `/` to `#patch_param_filter` with `0` notices while `g` still emits `1` `"no go-to"` notice; the remaining `8` non-owning screens emit `1` notice on `/` and `1` on `g`).
    2. `tests/test_id_registry.py`: bump measured `EXPECTED_SCANNED_TEST_FILES` `415 -> 416` for `tests/test_u2_inc3_patch_empty_hints.py`.

## EARS Requirements

### R-U2.13 — `/` shortcut on Patch Editor focuses `#patch_param_filter` with keystroke protection and `Esc` clear/release
- **Story:** `US-U2-3`
- **Pass threshold:** `3/3`
- **Negative control (`M13a` / `M13b` / `M13c`):** (`M13a`) Omit the `"patch"` `/` route in `navigation.py` so pressing `/` on `#screen_patch` leaves focus unchanged and emits a `"no find"` notice; (`M13b`) intercept `Escape` unconditionally on `#patch_param_filter` before `ListFilterInput.action_clear_list()` so `Esc` fails to clear a pasted multi-item list (`TC-LIST-FLT-02`); (`M13c`) omit `#patch_param_filter` from `_command_bar_input_focused()` or omit `Esc` focus release when `#patch_param_filter` is empty/single-token so focus stays trapped in `#patch_param_filter` or collapses `#status_log_drawer`.
- **Statement:** While `#screen_patch` is the active screen, the system shall route `/` in `NavigationMixin._focus_local_input()` to focus `#patch_param_filter` without altering `S19TuiApp._FIND_GOTO_INPUTS` or `_FIND_GOTO_INPUT_IDS`, treat `#patch_param_filter` as a protected find input in `_command_bar_input_focused()` so typing `.`, `,`, `+`, `-`, `g`, `q`, or `/` inserts literal text, allow `ListFilterInput.action_clear_list()` to run on `Escape` whenever `#patch_param_filter` holds two or more parsed names (`len(parse_parameter_list(focused.value)) >= 2`), and release focus on `Escape` otherwise to `#patch_sheet_body` (falling back to `_resolve_focus_target()` when `#patch_sheet_body` is unavailable) without collapsing `#status_log_drawer`.

### R-U2.14 — Retire stale `"Use the rail"` status copy across all non-owning `/` and `g` notices
- **Story:** `US-U2-3`
- **Pass threshold:** `3/3`
- **Negative control (`M14`):** Retain `"Use the rail to switch to Workspace, A2L or MAC."` in `s19_app/tui/app/navigation.py` so non-owning `/` or `g` notices still reference the retired activity rail.
- **Statement:** When `/` or `g` is pressed on a screen without a find or go-to input (`g` on `#screen_patch`, and `/` or `g` on the remaining eight non-owning screens), the system shall emit exactly one status notice containing `"no find"` or `"no go-to"` that directs the operator via `Ctrl+K` or the menu bar and contains zero occurrences of `"Use the rail"` anywhere in `s19_app/tui/`.

### R-U2.15 — Immediate Patch Editor V2 `Phys` placeholder sync on arrival and selection changes preserving `R-PE-DEF.39`
- **Story:** `US-U2-3`
- **Pass threshold:** `3/3`
- **Negative control (`M15a` / `M15b`):** (`M15a`) Leave `#patch_sheet_input.placeholder` unset in `StagingSheet._paint_v2_pane()` so `Phys` opens blank (`placeholder == ""` and `value == ""`) alongside populated `Dec`/`Hex`/`UTF-8` fields; (`M15b`) write `pair.phys_after` into `#patch_sheet_input.value` instead of `.placeholder` so unedited scalar rows violate `R-PE-DEF.39` and concatenate typed digits onto the old value.
- **Statement:** While `StagingSheet._paint_v2_pane()` renders a parameter row in Patch Editor V2, the system shall synchronize `#patch_sheet_input.placeholder` outside the `_v2_base_error` guard (E3 `R1`) immediately on arrival, row selection change, bench cursor movement, and bench tool switch to `f"+Δ operand ({pair.phys_after})"` when `pair.bench_tool == "d"`, `f"×% operand ({pair.phys_after})"` when `pair.bench_tool == "p"`, and `pair.phys_after` otherwise (setting `placeholder` to `""` when `row is None`), style `#patch_sheet_input > .input--placeholder` with `color: $text-muted` in `StagingSheet.DEFAULT_CSS` so unfocused, focused, and disabled read-only rows all render with `CR >= 3.0:1` (`0` `TUI-RUN-VIS-01` warnings, E3 `R1`), and keep `#patch_sheet_input.value == ""` on unedited scalar, enum, and bench rows (`R-PE-DEF.39`).

### R-U2.16 — Context-aware guided empty-state hints inside empty A2L `#a2l_tags_list` and MAC `#mac_records_list` tables
- **Story:** `US-U2-3`
- **Pass threshold:** `3/3`
- **Negative control (`M16a` / `M16b`):** (`M16a`) Omit `empty_hint` rendering in `_CopyRowTable.render_line()` so empty `#a2l_tags_list` and `#mac_records_list` paint blank rows beneath their column headers; (`M16b`) insert a synthetic DataTable row instead of rendering inside `render_line()` so `row_count` becomes `1` when empty and breaks empty-table invariants.
- **Statement:** While `#a2l_tags_list` or `#mac_records_list` has `row_count == 0` and widget height strictly greater than its header height, the system shall render one markup-safe, cell-width-clipped guided hint line in `DGRAY` inside `_CopyRowTable.render_line()` below the column header (`"No A2L loaded — press Ctrl+L to load an .a2l file (or p to open a project)."` when no A2L is loaded, `"No matching A2L tags — edit or clear FILTER (Esc) to show all tags."` when an A2L is loaded with zero visible matches, `"No MAC loaded — press Ctrl+L to load a .mac file (or p to open a project)."` when no MAC is loaded, and `"No MAC records parsed — inspect the loaded .mac file or load another (Ctrl+L)."` when a loaded MAC has zero parsed records), preserve `row_count == 0` and existing `#a2l_view` / `#a2l_tags_summary` / `#mac_records_summary` text verbatim, and delegate directly to `DataTable.render_line()` whenever `row_count > 0`.

### R-U2.17 — Runtime visual & contrast cleanliness on empty A2L/MAC tables and loaded Patch V2 across `136×48` and `80×24`
- **Story:** `US-U2-3`
- **Pass threshold:** `3/3`
- **Negative control (`M17`):** Render the empty-table hint with low-contrast foreground (`CR < 3.0:1`) or without cell-width clipping so `tui_audit.check_painted_surface()` emits `TUI-RUN-VIS-01` or `TUI-RUN-GEO-02` at `80×24` or `136×48`.
- **Statement:** While displaying empty A2L Explorer, empty MAC View, and loaded Patch Editor V2 at `136×48` and `80×24`, the system shall render all guided empty-state hints and synced `Phys` placeholders within widget bounds with `0` `TUI-RUN-GEO-02` geometry errors and `0` `TUI-RUN-VIS-01` contrast warnings (`CR >= 3.0:1`).

### R-U2.18 — Source-budget, CRLF preservation, `0` new `S19TuiApp` `self.*` attrs, frozen surfaces, zero-hex & `tui_lint` guards
- **Story:** `US-U2-3`
- **Pass threshold:** `3/3`
- **Negative control (`M18`):** Convert `s19_app/tui/app/shared.py` from CRLF to LF, assign a new `self.*` attribute in `navigation.py` or `compose_screens.py`, mutate `_FIND_GOTO_INPUTS` / `_FOCUS_TARGETS`, inject a raw `#RRGGBB` literal in modified lines, or introduce a new `tui_lint.py` finding.
- **Statement:** The system shall constrain Inc 3 source changes to `4/4` files (`s19_app/tui/app/navigation.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, `s19_app/tui/app/shared.py`, `s19_app/tui/app/compose_screens.py`), preserve CRLF line endings on `s19_app/tui/app/shared.py`, add zero new `self.*` attribute assignments in `navigation.py` and `compose_screens.py` (`TC-B100-09`), leave `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `_FOCUS_TARGETS`, `_FIND_GOTO_INPUTS`, and `_FIND_GOTO_INPUT_IDS` untouched, introduce zero raw `#RRGGBB` literals in modified source lines, and pass `tui_lint.py` with `0` errors and `0` warnings on `navigation.py`, `sheet.py`, and `compose_screens.py` while introducing zero new findings on `shared.py` beyond its untouched pre-existing line `255` `TUI-GLYPH-01` finding queued for Inc 5.
