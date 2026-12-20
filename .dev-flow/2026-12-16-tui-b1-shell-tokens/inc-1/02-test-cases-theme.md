# Cases, theme and stylesheet tokens

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-TB1.1/1 | (T-3) calm_dark_tokens exposes all 18 Calm Dark tokens matching active theme with copy-mutation safety | test_r_tb1_1_calm_dark_theme_registered_active_and_live_switchable | full |
| R-TB1.1/2 | (T-6) S19TuiApp.__init__ activates calm-dark even under TEXTUAL_THEME=textual-light and live theme switch updates $bg-base | test_r_tb1_1_calm_dark_theme_registered_active_and_live_switchable | full |
| R-TB1.2/1 | (T-4) build_calm_dark_theme uses literal hexes and parity with calm_dark_tokens; styles.tcss has 0 raw hexes outside comments and 0 light tokens | test_r_tb1_2_styles_tcss_zero_raw_hex_literals | full |
| R-TB1.3/1 | (T-1) CRC_FAMILY is #e66332 with CR >= 4.5:1 on all 3 depth surfaces and 23.0 deg separation from WAITING_HUMAN | test_r_tb1_3_crc_family_aa_contrast_and_waiting_hue_separation | full |
| R-TB1.4/1 | (T-2) text-muted is #969aad with CR >= 4.5:1 on all 3 depth surfaces and former #6b7280 rules resolve to #969aad | test_r_tb1_4_muted_text_aa_contrast_across_former_6b7280_rules | full |
| R-TB1.5/1 | (T-5) mounted ListView, DataTable, unfocused Input border, and Input placeholder paint Calm Dark theme vars with 13/13 cues >= 4.5:1 on #1b233a | test_r_tb1_5_cursor_placeholder_border_blurred_theme_variables_and_contrast | full |
| R-TB1.6/1 | (T-8) semantic baseline color parity holds against 4d9bef86e except #c9562b->#e66332 and #6b7280->#969aad | test_r_tb1_6_semantic_baseline_color_parity_without_byte_locks | full |
| R-TB1.7/1 | (T-7) _init_app_theme rejects unknown, empty, whitespace, non-string, and control-char theme names with bounded escaped ValueError | test_r_tb1_7_in_repo_static_raw_hex_detector_and_invalid_theme_rejection | full |
| R-TB1.7/2 | (T-9) in-repo static stylesheet check flags injected raw hex in selector or border-title rules while ignoring comments and ID selectors | test_r_tb1_7_in_repo_static_raw_hex_detector_and_invalid_theme_rejection | full |
