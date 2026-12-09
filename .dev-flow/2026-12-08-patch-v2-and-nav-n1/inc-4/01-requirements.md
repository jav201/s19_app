# Inc 4 Requirements — `N1` Shell Cutover & Batch Closeout

- **Batch:** `2026-12-08-patch-v2-and-nav-n1`
- **Increment:** `inc-4`
- **User Stories:** `US-NAV-N1-1`, `US-NAV-N1-2`, `US-PE-V2-2`
- **US-NAV-N1-1:** As a power user of `s19_app`, I navigate all screens through a clean 1-row grouped top menubar (`Work / Inspect / Calibrate / Flows`) with non-reflowing floating dropdowns while keeping all keyboard shortcuts (`1`–`9`, `0`, `=`, `^K`).
- **US-NAV-N1-2:** As an engineer working in dense screens (`Patch Editor V2`, `A2L Explorer`, `Flow Builder`), retiring the 22-column left rail reclaims horizontal width across every screen so `V2`'s precision `Limits` track, 16-byte `ASCII` grid, and 8×8 `MAP` heatmap fit unclipped.
- **US-PE-V2-2:** As a calibration engineer, the Patch Editor sheet fits my terminal with zero horizontal scrollbar and places the live 4-base editor directly alongside the selected row or bench cell instead of behind a cramped bottom input or detached Inspector tab.
- **Target Source Files (3/4):**
  - `s19_app/tui/app/core.py`
  - `s19_app/tui/app/navigation.py`
  - `s19_app/tui/styles.tcss`

## EARS Requirements

### R-NAV-N1.7 — Mount `TopMenuBar` and `TopDropdown` in `S19TuiApp` and retire visible 22-col left rail
- **Story:** `US-NAV-N1-2`
- **Pass threshold:** `3/3`
- **Negative control (`M21`):** Keep `#rail_slot` visible (`display: block`) so `#workspace_body` loses 22 horizontal columns.
- **Statement:** When `S19TuiApp` mounts, the system shall display `#n1_menubar` (height 1) above `#workspace_shell`, mount `#n1_dropdown` on `layer: overlay` over `Screen { layers: base overlay; }`, hide `#rail_slot` and `.db-screen-header` (`display: none`) so `#workspace_body` reclaims the full horizontal width (`width >= screen.width - 4`), and preserve `S19TuiApp.SCREEN_CONTAINER_IDS` and `S19TuiApp.BINDINGS` unchanged.

### R-NAV-N1.8 — Keyboard `Alt+1..4` and click group toggles open floating dropdown without reflow
- **Story:** `US-NAV-N1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M22`):** Ignore `alt+1`..`alt+4` in `NavigationMixin.on_key` so keyboard menu activation fails.
- **Statement:** When the operator presses `Alt+1`, `Alt+2`, `Alt+3`, or `Alt+4` (or clicks a menubar group button), the system shall toggle the corresponding floating dropdown (`work`, `inspect`, `calibrate`, `flows`) over `#workspace_shell` without changing `#workspace_body.region`, focus the dropdown's active/first item, and close the dropdown on `Escape` or toggling the same group again.

### R-NAV-N1.9 — Full screen switching via dropdown items and preserved direct shortcuts (`1`–`9`, `0`, `=`)
- **Story:** `US-NAV-N1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M23`):** Omit `_sync_top_menu()` inside `NavigationMixin.action_show_screen` so `#n1_menubar` fails to track direct `1`–`9`/`0`/`=` jumps.
- **Statement:** When the operator selects a screen from `#n1_dropdown` or presses any direct shortcut (`1`–`9`, `0`, `=`), the system shall switch to the target screen, dismiss any open dropdown, highlight the active group in `#n1_menubar`, and update `#n1_crumb` to name the active screen.

### R-NAV-N1.10 — Live menubar utility actions (`? Help` and active screen's `Open <folder>/`)
- **Story:** `US-NAV-N1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M24`):** Leave `#n1_folder` hidden on Patch Editor (`"patch"`) instead of surfacing its `Open patches/` chip.
- **Statement:** When the active screen owns an `OpenFolderChip` (`patch`, `check_editor`, `checks`, `crc_designer`, `flow`, `flow_execution`), `#n1_menubar` shall display `#n1_folder` carrying that chip's label and pressing `#n1_folder` shall delegate to the screen's `OpenFolderChip`; pressing `#n1_help` shall open the active window's help screen via `action_show_help_panel()`.

### R-NAV-N1.11 — Reclaimed horizontal budget widens Patch Editor V2 workbench to `67% / 33%`
- **Story:** `US-PE-V2-2`
- **Pass threshold:** `3/3`
- **Negative control (`M25`):** Re-enable `#rail_slot` so Patch Editor V2 `#v2_left_col` shrinks below 80 columns at `136×48`.
- **Statement:** When `S19TuiApp` runs at `136×48` on Patch Editor (`6`), the system shall give `#v2_left_col` at least 84 columns alongside `#v2_right_pane` (`>= 38` columns) with `show_horizontal_scrollbar == False` and `#patch_inspector.region.height == 6`.

### R-NAV-N1.12 — Hue census, `tui_lint --strict`, and clean `BINDINGS` parity preserved
- **Story:** `US-NAV-N1-2`
- **Pass threshold:** `3/3`
- **Negative control (`M26`):** Introduce an unclaimed `#123456` hex color in the `N1` section of `styles.tcss` or mutate `S19TuiApp.BINDINGS`.
- **Statement:** The system shall style `#n1_menubar` and `#n1_dropdown` in `s19_app/tui/styles.tcss` using only existing Calm Dark tokens and claimed palette literals so the repository hue census passes, keep `S19TuiApp.BINDINGS` unchanged, and pass `tui_lint.py --strict` with zero errors or warnings.
