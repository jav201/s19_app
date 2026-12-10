# Inc 1 Requirements — Variant B Shell Chrome & Collapsible Log Drawer

- **Batch:** `2026-12-09-u1-shell-focus-nav`
- **Increment:** `inc-1`
- **User Stories:** `US-U1-1`
- **US-U1-1:** As a calibration engineer using `s19_app` across `80×24`, `118×30`, and `136×48` terminals, I want the shell to reclaim wasted fixed chrome (removing outer `Screen` padding, retiring the redundant `Header`, collapsing the 7-row idle status/progress/log pit into a 1-row live status ribbon with an inline busy-only progress indicator and collapsible `[Log ▴]` drawer, and compacting the Issues filter bar) so content never collapses to zero height at `80×24` and wide views gain 7–8 usable rows.
- **Target Source Files (`3/4`):**
  - `s19_app/tui/app/core.py`
  - `s19_app/tui/app/shell.py`
  - `s19_app/tui/styles.tcss` *(overrides appended after line 5184, preserving the `b514b07` guarded prefix)*
- **Shared Interfaces & Supersessions (E3 Ruled):**
  - `#workspace_status_bar` keeps `#status_line`, `#status_text`, `#status_context`, `#progress_bar`, and `#log_line_1`..`#log_line_4` mounted so `set_status`, `set_file_status`, `set_progress(value, message=None)`, `begin_busy`/`step_busy`/`end_busy`, `AT-B78-08`/`11` (`1 <= h <= 7`), `TC-B79-02` (`max-width: 70%` with `_CONTEXT_BAR_INSET = 2`), and `LLR-176.2a` (`#progress_bar` queried only in `set_progress`) stay intact.
  - Supersedes `LLR-176.1s` (permanent idle progress row) with Variant B zero-jump 1-row idle/busy stability (`#workspace_status_bar.region.height == 1` and `#workspace_shell.region.height` unchanged across idle/busy), and updates `LLR-150.6` (`TC-B97-71`) for `Screen { padding: 0; }`.
  - `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `TC-B100-09` session snapshot census (zero new `self.*` attributes), and hue census (`_EXCLUDED_LITERALS`) remain unchanged in Inc 1.

## EARS Requirements

### R-U1.1 — Zero outer `Screen` padding and retired redundant `Header`
- **Story:** `US-U1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M1`):** Restore `padding: 1;` on `Screen` or show `Header` with non-zero height in the appended `s19_app/tui/styles.tcss` block.
- **Statement:** The system shall render the root `Screen` with `0` outer padding and hide the redundant top `Header` widget so `#n1_menubar` renders at `y == 0` spanning full viewport width and `#key_bar` reaches `y + height == viewport.height`.

### R-U1.2.1 — One-row idle `#workspace_status_bar` ribbon with hidden `#progress_bar`
- **Story:** `US-U1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M2a`):** Keep `#progress_bar` displayed while idle or keep `border-top` / extra padding so idle `#workspace_status_bar` height exceeds `1`.
- **Statement:** While no busy run is active and `#status_log_drawer` is collapsed, the system shall render `#workspace_status_bar` at height `1` row with `#progress_bar` hidden (`display: none`) and `#status_context` visible alongside `#status_text` and `#status_log_toggle`.

### R-U1.2.2 — Inline busy `#progress_bar` inside `#status_line` without 80-col overflow
- **Story:** `US-U1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M2b`):** Fail to add `.-busy` on `#progress_bar` / `#status_line` inside `set_progress` when busy runs exist, or keep `#status_context` shown while busy so `#status_log_toggle` overflows at `80×24`.
- **Statement:** While one or more busy runs are active, the system shall display `#progress_bar` (`.-busy`, compact `Bar` width `12`) inline inside `#status_line` at height `1` row while hiding `#status_context` so `#status_text`, `#progress_bar`, and `#status_log_toggle` fit on one row with zero vertical shell jump across `80×24` through `136×48`.

### R-U1.2.3 — Restore idle status bar when the last busy run completes
- **Story:** `US-U1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M2c`):** Leave `.-busy` set on `#progress_bar` or `#status_line` after the last busy run ends, or clear `.-busy` prematurely when a second overlapping busy run is still active.
- **Statement:** When the last active busy run ends via `end_busy`, the system shall remove `.-busy` from `#progress_bar` and `#status_line` so `#progress_bar` hides and `#status_context` reappears on the 1-row `#workspace_status_bar`.

### R-U1.3.1 — Collapsible `#status_log_drawer` toggled by `#status_log_toggle` and `Ctrl+J`
- **Story:** `US-U1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M3a`):** Leave `#status_log_drawer` open at mount, fail to toggle `.-open` on `#status_log_toggle` click or `ctrl+j`, or let `ctrl+j` double-toggle / insert a newline into a focused `Input` or `TextArea`.
- **Statement:** When the operator activates `#status_log_toggle` or presses `ctrl+j` on the default screen (no modal active), the system shall toggle `.-open` on `#status_log_drawer` (default collapsed at mount, `height == 0`; open displays single-line `#log_line_1` through `#log_line_4` keeping total bar height `<= 5`) and display the buffered log count (`0`–`4`) with state chevron `Log (<n>) ▾` when open or `Log (<n>) ▴` when collapsed.

### R-U1.3.2 — Collapse open `#status_log_drawer` on `Escape` without stealing modal or overlay `Escape`
- **Story:** `US-U1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M3b`):** Ignore `escape` when `#status_log_drawer` is open on the default screen, or intercept `escape` in `on_event` before widget `BINDINGS` (`ListFilterInput`, `ABDiffPanel`, `BenchSheet`), an active modal, `#n1_dropdown`, or a focused find/go-to input handle it.
- **Statement:** While `#status_log_drawer` is open on the default screen and no active modal, widget `Escape` binding (`ListFilterInput`, `ABDiffPanel`, `BenchSheet`, `StagingSheet`), open `#n1_dropdown`, or focused find/go-to input claims the key, when the operator presses `escape`, the system shall collapse `#status_log_drawer` via `S19TuiApp.key_escape` (invoked by `App._on_key -> dispatch_key` only after `_check_bindings` returns `False`) and update `#status_log_toggle` to `Log (<n>) ▴`.

### R-U1.4 — Hostile-input C-17 scrubbing on log drawer and count-only toggle label
- **Story:** `US-U1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M4`):** Pass raw unescaped or ANSI/C0-containing text into `#log_line_4` without `safe_text` scrubbing, or interpolate status text into `#status_log_toggle.label` as parsed markup.
- **Statement:** If a status or log entry contains Rich markup brackets, ANSI CSI escape sequences, or C0/C1/DEL control characters, then the system shall scrub control characters via `safe_text` before painting `#log_line_1` through `#log_line_4` (`markup=False`) and render `#status_log_toggle` via plain `Text` limited strictly to `Log (<n>) ▴`/`▾`.

### R-U1.5 — Compact 1-row `#validation_issues_filters` preventing `80×24` Issues zero-height collapse
- **Story:** `US-U1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M5`):** Keep `#validation_issues_filters` buttons at default 3-row height with `padding-top: 1` or allow `#validation_issues_groups` to collapse to height `< 8` at `80×24`.
- **Statement:** While `#screen_issues` is displayed at viewport `80×24` with a loaded firmware image, the system shall render `#validation_issues_filters` at height `1` row with all four filter buttons fitting within `80` columns and allocate at least `8` rows of painted height (`region.height >= 8`) to `#validation_issues_groups`.

### R-U1.6 — Reclaimed vertical canvas on `136×48` Workspace with preserved shell, inset, session, and hue invariants
- **Story:** `US-U1-1`
- **Pass threshold:** `3/3`
- **Negative control (`M6`):** Fail to reclaim `#ws_center.region.height >= 34` at `136×48`, leave `_CONTEXT_BAR_INSET != 2`, add a new `self.*` attribute breaking `TC-B100-09`, or introduce an uncensused raw `#RRGGBB` literal in `s19_app/tui/styles.tcss`.
- **Statement:** While `#screen_workspace` is displayed at viewport `136×48` with a loaded firmware image and collapsed log drawer, the system shall allocate at least `34` rows of painted height to `#ws_center`, maintain `_CONTEXT_BAR_INSET == 2` matching `#workspace_status_bar` width (`TC-B79-02`), introduce zero new `S19TuiApp` instance attributes (`TC-B100-09`), and keep `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, and the `b514b07` CSS prefix intact with zero new raw `#RRGGBB` literals.
