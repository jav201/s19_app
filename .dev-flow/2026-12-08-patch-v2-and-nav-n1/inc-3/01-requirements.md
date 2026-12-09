# Inc 3 Requirements — Grouped 1-Row Top Menubar & Floating Overlay Dropdown (`N1`)

- **Batch:** `2026-12-08-patch-v2-and-nav-n1`
- **Increment:** `inc-3`
- **User Stories:** `US-NAV-N1-1`, `US-NAV-N1-2`
- **US-NAV-N1-1:** As a power user of `s19_app`, I navigate all screens through a clean 1-row grouped top menubar (`Work / Inspect / Calibrate / Flows`) with non-reflowing floating dropdowns while keeping all keyboard shortcuts (`1`–`9`, `0`, `=`, `^K`).
- **US-NAV-N1-2:** As an engineer working in dense screens (`Patch Editor V2`, `A2L Explorer`, `Flow Builder`), retiring the 22-column left rail reclaims horizontal width across every screen so `V2`'s precision `Limits` track, 16-byte `ASCII` grid, and 8×8 `MAP` heatmap fit unclipped.
- **Target Source Files (2/4):**
  - `s19_app/tui/top_menu.py` *(new — presentational `TopMenuBar`, `TopDropdown`, and canonical `NAV_GROUPS` / `SCREEN_BY_KEY` taxonomy)*
  - `s19_app/tui/window_help.py` *(document `N1` grouped top menubar navigation in Workspace help)*

## EARS Requirements

### R-NAV-N1.1 — Exact 12-screen taxonomy across 4 semantic domain groups
- **Story:** `US-NAV-N1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M15`):** Drop `"flow_execution"` from `NAV_GROUPS` so the taxonomy misses a key of `S19TuiApp.SCREEN_CONTAINER_IDS`.
- **Statement:** The system shall define `NAV_GROUPS` in `s19_app/tui/top_menu.py` with four ordered groups (`work` / `Alt+1`, `inspect` / `Alt+2`, `calibrate` / `Alt+3`, `flows` / `Alt+4`) whose combined screen keys match `S19TuiApp.SCREEN_CONTAINER_IDS` 1-to-1 with unique keys, 1-cell safe glyphs (`TUI-GLYPH-01`), and zero hardcoded demo badge strings.

### R-NAV-N1.2 — Single-row `TopMenuBar` active group, breadcrumb, live badges, and dynamic folder chip
- **Story:** `US-NAV-N1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M16`):** Keep `#n1_folder` displayed when `folder_label=None` or fail to mark `-active-grp` on the active screen's group button.
- **Statement:** When `TopMenuBar.sync(active_screen, open_group, badges=None, folder_label=None)` runs, the system shall occupy exactly 1 row (`height == 1`), mark `-active-grp` on the active screen's group button (and `-open-grp` when its dropdown is open), render the active screen glyph, label, and C-17-scrubbed live badge in `#n1_crumb`, and show `#n1_folder` with `folder_label` only when `folder_label` is non-empty.

### R-NAV-N1.3 — Presentational message contract for menubar buttons
- **Story:** `US-NAV-N1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M17`):** Drop `TopMenuBar.GroupToggled` posting in `TopMenuBar.on_button_pressed`.
- **Statement:** When the operator presses a group button (`#n1_grp_<id>`), `#n1_help`, or `#n1_folder` on `TopMenuBar`, the system shall stop the raw `Button.Pressed` event and post `TopMenuBar.GroupToggled(group_id)`, `TopMenuBar.HelpRequested()`, or `TopMenuBar.FolderRequested()` respectively without calling any engine or service directly (`C-7`).

### R-NAV-N1.4 — Non-reflowing pre-composed floating `TopDropdown` with zero `DuplicateIds`
- **Story:** `US-NAV-N1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M18`):** Remove `layer: overlay` or fail to hide non-matching group items via `n1-hidden` in `TopDropdown.sync_group`.
- **Statement:** When `TopDropdown.sync_group(group_id, active_screen, badges=None)` opens a group over a `("base", "overlay")` screen, the system shall render on `layer: overlay` with zero reflow of sibling body containers, pre-compose all 12 `#n1_go_<key>` items once so switching groups repeatedly never raises `DuplicateIds`, show only the open group's items with `▸ ` and `-cur` on `active_screen`, and anchor horizontally under the open group.

### R-NAV-N1.5 — Dropdown selection, keyboard navigation (`Up`/`Down`/`Esc`), and C-17 badge scrubbing
- **Story:** `US-NAV-N1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M19`):** Ignore `Escape` in `TopDropdown.on_key` so `DismissRequested` is never posted.
- **Statement:** When `TopDropdown` is open, pressing a visible screen item shall post `TopDropdown.ScreenSelected(screen_key)`, `Up`/`Down` arrows shall move focus across visible items, `Escape` shall post `TopDropdown.DismissRequested()`, and any hostile markup or control characters in `badges` or `folder_label` shall be rendered literally and scrubbed (`C-17`).

### R-NAV-N1.6 — Workspace help documentation and zero raw hex / service imports (`C-7`)
- **Story:** `US-NAV-N1-2`
- **Pass threshold:** `3/3`
- **Negative control (`M20`):** Add a raw `#123456` hex literal to `s19_app/tui/top_menu.py` or omit `Alt+1..4` from `WINDOW_HELP_SECTIONS["workspace"]`.
- **Statement:** The system shall keep `s19_app/tui/top_menu.py` free of raw `#RRGGBB` literals and service/engine imports (`C-7`), pass `tui_lint.py --strict`, and document the grouped top menubar (`Work / Inspect / Calibrate / Flows`, `Alt+1..4`, `Esc`) in `WINDOW_HELP_SECTIONS["workspace"]`.
