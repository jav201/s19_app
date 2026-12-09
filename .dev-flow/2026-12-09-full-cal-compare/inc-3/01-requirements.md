# Inc 3 Requirements — Navigation Reconciliation & Compare Hub Restoration

- **Batch:** `2026-12-09-full-cal-compare`
- **Increment:** `inc-3`
- **User Stories:** `US-FULL-CMP-4`
- **US-FULL-CMP-4:** As a TUI operator switching between `Patch Editor`, `Import CDFX`, `A2B Diff` (`Images | A2L | MAC | Full Cal Set`), and `Flow Builder`, I want reconciled N1 top navigation (direct `Import CDFX` under `Calibrate ▾`, direct `Full Cal Set` under `Inspect ▾`, live sub-view breadcrumbs, and restored 1-row Compare Hub mode bar `#diff_hub_header`) without breaking frozen shell bindings or reclaiming-width invariants.
- **Target Source Files (4/4):**
  - `s19_app/tui/top_menu.py`
  - `s19_app/tui/screens_directionb/mac_compare.py`
  - `s19_app/tui/app/navigation.py`
  - `s19_app/tui/styles.tcss`

## EARS Requirements

### R-FULL-CMP.14 — Direct `Import CDFX` and `Full Cal Set` actions in N1 floating dropdown
- **Story:** `US-FULL-CMP-4`
- **Pass threshold:** `3/3`
- **Negative control (`M14`):** Omit `import_cdfx` or `full_cal_compare` from `NAV_GROUP_ACTIONS` / `TopDropdown`, or break `NAV_GROUPS` 1-to-1 parity with `SCREEN_CONTAINER_IDS`.
- **Statement:** `s19_app/tui/top_menu.py` shall declare `NAV_GROUP_ACTIONS` exposing `Import CDFX` (`#n1_act_import_cdfx`, 1-cell glyph `⇩`) under `Calibrate` and `Full Cal Set` (`#n1_act_full_cal_compare`, 1-cell glyph `★`) under `Inspect` while keeping `NAV_GROUPS` strictly 1-to-1 with `S19TuiApp.SCREEN_CONTAINER_IDS`; `TopDropdown` shall render visible action items alongside group screens, include them in Up/Down keyboard navigation, and post `TopDropdown.ActionSelected(action_id)` on activation.

### R-FULL-CMP.15 — Live sub-view breadcrumb in `TopMenuBar` with C-17 scrubbing
- **Story:** `US-FULL-CMP-4`
- **Pass threshold:** `3/3`
- **Negative control (`M15`):** Ignore `subview` in `TopMenuBar.sync` / `set_subview` or fail to strip ANSI CSI / C0 control sequences from sub-view text.
- **Statement:** `TopMenuBar.sync(..., subview=None)` and `TopMenuBar.set_subview(subview)` shall render `› <subview>` after the active screen label in `#n1_crumb` whenever a non-empty sub-view is active, scrubbing all ANSI CSI and C0/DEL characters via `_scrub_plain` (`C-17`).

### R-FULL-CMP.16 — `Calibrate ▾` round-trip reconciliation between `Import CDFX` and `Patch Editor`
- **Story:** `US-FULL-CMP-4`
- **Pass threshold:** `3/3`
- **Negative control (`M16`):** Leave `#cdfx_import_panel` stuck open when selecting `Calibrate ▾ -> Patch Editor`, or omit `"Import CDFX"` from `#n1_crumb` when launching `Calibrate ▾ -> Import CDFX`.
- **Statement:** Selecting `Calibrate ▾ -> Import CDFX` (`#n1_act_import_cdfx`) in `S19TuiApp` shall close the dropdown, activate `#screen_patch` with `#cdfx_import_panel` visible, and display `Patch Editor › ⇩ Import CDFX` in `#n1_crumb`; subsequently selecting `Calibrate ▾ -> Patch Editor` (`#n1_go_patch`) shall restore `#patch_editor_panel`, hide `#cdfx_import_panel`, and clear the `Import CDFX` sub-view crumb.

### R-FULL-CMP.17 — Restored 1-row Compare Hub mode bar (`#diff_hub_header`) with 4th mode `★ Full Cal Set`
- **Story:** `US-FULL-CMP-4`
- **Pass threshold:** `3/3`
- **Negative control (`M17`):** Keep `#diff_hub_header` hidden (`height == 0` via `.db-screen-header { display: none; }`) or omit `("full_cal", "diff_mode_full_cal", "★ Full Cal Set")` from `DIFF_HUB_MODES`.
- **Statement:** `DiffHubHeader` (`#diff_hub_header`) shall detach from `.db-screen-header` (using `.diff-hub-bar`), hide only its redundant `.db-screen-title`, remain visible at `height == 1` inside `#screen_diff` while all retired `.db-screen-header` banners stay hidden, expose all 4 mode chips (`Images`, `A2L`, `MAC`, `★ Full Cal Set`), and selecting `Inspect ▾ -> Full Cal Set` (`#n1_act_full_cal_compare`) shall navigate to `#screen_diff`, highlight `#diff_mode_full_cal`, and update `#n1_crumb` to `A2B Diff › ★ Full Cal Set`.

### R-FULL-CMP.18 — C-7 purity, raw-hex-free top menu, and zero frozen shell regressions
- **Story:** `US-FULL-CMP-4`
- **Pass threshold:** `3/3`
- **Negative control (`M18`):** Introduce a service import in `top_menu.py` or `mac_compare.py`, or a raw `#RRGGBB` literal in `top_menu.py`.
- **Statement:** `s19_app/tui/top_menu.py` and `s19_app/tui/screens_directionb/mac_compare.py` shall contain zero `s19_app.tui.services` imports (`C-7`), `top_menu.py` shall remain raw-hex-free, and `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, and `WINDOW_KEYS` shall remain unchanged.
