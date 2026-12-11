# Inc 1 Requirements — Layout Clipping, CDFX/Full-Cal Ergonomics, Contrast & Zero-Shift Map Focus

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-1`
- **User Story:** `US-U2-1`
- **US-U2-1:** As an engineer using `s19_app` across `80×24` and `136×48` terminals, I want zero off-screen widget clipping across A2L Explorer, CDFX Import, and Full Cal Set Compare, CDFX Import landing focus directly on `#cdfx_imp_path`, Full Cal path inputs showing filename tails, readable disabled pagination chips (`CR >= 3.0:1`), and zero-shift `#memory_map_panel:focus` cues so band-bar clicks never drift.
- **Target Source Files (`4/4`):**
  - `s19_app/tui/app/compose_screens.py`
  - `s19_app/tui/screens_directionb/cdfx_import.py`
  - `s19_app/tui/screens_directionb/full_cal_compare.py`
  - `s19_app/tui/styles.tcss` *(append-only strictly after line `5379`, preserving the `b514b07` guarded prefix byte-identically and using Calm Dark tokens only)*
- **Shared Interfaces & Contracts Preserved:**
  - All existing DOM IDs on A2L Explorer (`#a2l_tags_filters`, `#a2l_filter_mode_tag`, `#a2l_tags_filter_input`, `#a2l_paste_list_button`, `#a2l_filter_field`, `#a2l_filter_all`, `#a2l_filter_invalid`, `#a2l_filter_inmem`, `#a2l_tag_find_input`, `#a2l_tag_find_next`, `#a2l_page_prev_button`, `#a2l_page_next_button`), CDFX Import (`#cdfx_imp_action_row`, `#cdfx_imp_path`, `#cdfx_imp_report_dest`, etc.), and Full Cal Set Compare (`#full_cal_compare_panel`, `#fcc_dir_a2b`, `#fcc_dir_b2a`, `#fcc_funnel_input`, `#fcc_export_json_btn`, `#fcc_img_a`, `#fcc_a2l_a`, `#fcc_mac_a`) remain mounted with identical IDs and message semantics.
  - `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `_FOCUS_TARGETS`, `ENABLE_COMMAND_PALETTE = True`, `TC-B100-09` session census (`0` new `self.*` attributes on `S19TuiApp`), C-7 purity on `cdfx_import.py` and `full_cal_compare.py`, zero new raw `#RRGGBB` hex literals in `styles.tcss` and `full_cal_compare.py`, and `tui_lint.py --strict` `0E/0W` across all 4 modified source files.
  - Registered legacy test updates:
    1. `tests/test_id_registry.py`: bump measured `EXPECTED_SCANNED_TEST_FILES` `413 -> 414` for `tests/test_u2_inc1_layout_contrast_map.py`.

## EARS Requirements

### R-U2.1 — Compact 2-row A2L Explorer `#a2l_tags_filters` toolbar with zero off-screen clipping at `136×48` and `80×24`
- **Story:** `US-U2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M1`):** Revert `#a2l_tags_filters` to a single horizontal row of default 16-col × 3-row buttons so `#a2l_page_next_button` clips off-screen (`TUI-RUN-GEO-02`) at `136×48` and 5 controls clip at `80×24`.
- **Statement:** While `#screen_a2l` is displayed at `136×48` and `80×24` with a loaded firmware image and A2L file, the system shall group the 11 controls inside `#a2l_tags_filters` across two compact 1-row horizontal sub-rows (`#a2l_filter_row_primary` holding `#a2l_filter_mode_tag`, `#a2l_tags_filter_input`, `#a2l_paste_list_button`, and `#a2l_filter_field`; `#a2l_filter_row_secondary` holding `#a2l_filter_all`, `#a2l_filter_invalid`, `#a2l_filter_inmem`, `#a2l_tag_find_input`, `#a2l_tag_find_next`, `#a2l_page_prev_button`, and `#a2l_page_next_button`) with `overflow-x: auto` in the `80×24` `-short` regime (E3 R1b) so `#a2l_tags_filters.region.height <= 2`, `0` `TUI-RUN-GEO-02` errors occur at both `136×48` and `80×24`, and at `136×48` all 11 controls paint wholly inside `#a2l_tags_pane` with `#a2l_tags_filter_input.region.width >= 20` and `#a2l_tag_find_input.region.width >= 10`.

### R-U2.2 — CDFX Import 2-row action bar eliminating `80×24` clipping and direct `#cdfx_imp_path` landing focus
- **Story:** `US-U2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M2a` / `M2b`):** (`M2a`) Keep all action chips and `#cdfx_imp_report_dest` on one horizontal row so `#cdfx_imp_report_dest` clips outside `80` columns (`TUI-RUN-GEO-02`); (`M2b`) omit focusing `#cdfx_imp_path` when `#cdfx_import_panel` opens with no loaded plan so focus lands on `#cdfx_imp_load_button`.
- **Statement:** While `#cdfx_import_panel` is displayed at `80×24` and `136×48`, the system shall organize `#cdfx_imp_action_row` (`height: auto`) into two compact 1-row sub-rows (`#cdfx_imp_action_row_primary` and `#cdfx_imp_action_row_secondary`) so every visible action control and `#cdfx_imp_report_dest` (`region.width >= 12` at `80×24`, even with handoff chips visible) paints wholly inside viewport width with `0` `TUI-RUN-GEO-02` errors, and land keyboard focus directly on `#cdfx_imp_path` whenever `#cdfx_import_panel` transitions from hidden to visible with no loaded CDFX plan on the default screen (without stealing focus from an open `#n1_dropdown` or modal per E3 R2c).

### R-U2.3 — Vertically scrollable Full Calibration Set Compare at `80×24` and filename-tail scroll on prefill
- **Story:** `US-U2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M3a` / `M3b`):** (`M3a`) Keep `#full_cal_compare_panel` non-scrollable (`overflow-y: hidden`) so `#fcc_dir_a2b`, `#fcc_dir_b2a`, `#fcc_funnel_input`, and `#fcc_export_json_btn` raise `TUI-RUN-GEO-02` at `80×24`; (`M3b`) omit the post-layout horizontal tail scroll in `prefill_set_a` so `scroll_offset.x` stays `0` and long prefilled paths paint only their leading directory prefix.
- **Statement:** While `#full_cal_compare_panel` is displayed at `80×24` and `136×48`, the system shall make `#full_cal_compare_panel` vertically scrollable (`allow_vertical_scroll is True`) with narrow-viewport responsive `.fcc-mac-input`, compact `.fcc-chip` / `.fcc-search`, and stacked `.fcc-deck` (E3 R3b) so all interactive controls produce `0` `TUI-RUN-GEO-02` errors with `#fcc_search` and `#fcc_funnel_input` painted visibly inside `80×24`, and schedule a post-layout tail scroll (`scroll_to(x=max_scroll_x, animate=False)`) inside `FullCalComparePanel.prefill_set_a` (E3 R3a) so long prefilled paths scroll (`scroll_offset.x > 0`) to display their filename tail in the painted compositor strip.

### R-U2.4 — Readable disabled pagination chip and dim KeyBar contrast (`CR >= 3.0:1`, `0` `TUI-RUN-VIS-01` warnings)
- **Story:** `US-U2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M4`):** Remove the appended disabled pagination chip and `.key-bar--dim` contrast rules in `s19_app/tui/styles.tcss` so disabled `Prev`/`Next` chips drop back to `CR = 2.38:1` (`TUI-RUN-VIS-01` warning).
- **Statement:** While pagination chips (`#check_param_page_prev_button`, `#check_param_page_next_button`, `#patch_param_page_prev_button`, `#patch_param_page_next_button`, `#a2l_page_prev_button`, `#a2l_page_next_button`, `#mac_page_prev_button`, `#mac_page_next_button`) are disabled or `#key_bar KeyRow > .key-bar--dim` renders dim KeyBar tokens (E3 R4a/R4b), the system shall style them using Calm Dark tokens with specificity overriding `#patch_editor_panel .patch-chip-entry .patch-chip` to achieve painted foreground-to-background contrast ratio `CR >= 3.0:1` (`0` `TUI-RUN-VIS-01` warnings across Check Editor, Patch Editor, A2L Explorer, MAC View, and Compare Hub at `136×48` and `80×24`) while preserving visual distinction from enabled bold accent chips.

### R-U2.5 — Zero-shift `#memory_map_panel:focus` dual-channel cue restoring `.map-band-bar` click accuracy
- **Story:** `US-U2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M5a` / `M5b`):** (`M5a`) Retain `border-left: thick $accent-calm` on `#memory_map_panel:focus` so `.map-band-bar.region.x` shifts by `1` column on focus and breaks `tests/test_map_click_chain.py::test_ac6_*`; (`M5b`) remove all visible focus styling on `#memory_map_panel:focus` so focused vs. unfocused compositor strips become identical (`TUI-RUN-FOC-02`).
- **Statement:** While `#screen_map` is displayed at `120×30` and `136×48`, the system shall render `#memory_map_panel:focus` using a zero-shift dual-channel cue (`border-left: none`, `outline-left: thick $accent-calm`, `background: $odd-row`, `background-tint: $accent-calm 12%`) so focused vs. unfocused compositor strips differ visibly (`TUI-RUN-FOC-02` clean) while keeping `.map-band-bar.region.x` and `BandSegment.region.x` byte-identical across focus transitions so all `tests/test_map_click_chain.py` click tests pass.

### R-U2.6 — Append-only CSS, hue census, C-7/zero-hex purity, zero new `S19TuiApp` `self.*` attrs & `tui_lint` `0E/0W`
- **Story:** `US-U2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M6`):** Insert a raw `#RRGGBB` literal into the appended Inc 1 CSS block or `full_cal_compare.py`, edit lines `1..5379` of `styles.tcss`, or add a `self.*` attribute assignment in `compose_screens.py`.
- **Statement:** The system shall append all Inc 1 CSS rules strictly after line `5379` of `s19_app/tui/styles.tcss` using only existing Calm Dark tokens (preserving lines `1..5379` byte-identically and passing the repository hue census), keep `cdfx_import.py` and `full_cal_compare.py` C-7 pure (and `full_cal_compare.py` free of raw `#RRGGBB` literals), add zero new `self.*` assignments in `compose_screens.py` (`TC-B100-09`), preserve frozen `S19TuiApp.BINDINGS` / `SCREEN_CONTAINER_IDS` / `WINDOW_KEYS` / `_FOCUS_TARGETS`, and pass `tui_lint.py --strict` with `0` errors and `0` warnings across all modified Python files.
