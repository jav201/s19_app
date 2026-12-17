# Rulings, TUI Design 0.8.0 Batch 1, increment 1

Operator Option A ruling (2026-12-16): supersede the 10 legacy `styles.tcss` byte-prefix locks (`test_b97_flow_builder.py`, `test_b97_flow_execution.py`, `test_u1_inc1_shell_chrome.py`, `test_u1_inc2_focus_chrome.py`, `test_u2_inc1_layout_contrast_map.py`, `test_batch_c_focus_and_css.py`, `test_batch_d_inc1/2/3_hardening.py`, `test_batch_e_inc1_flow_usability.py`) with a semantic token and rendered-color parity guard so `styles.tcss` resolves dynamically through `CALM_DARK_THEME.variables` and clears all 83 selector raw hexes.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/styles.tcss`, `inc-1/01-requirements.md`, `inc-1/graph.md` (removed shadowing top-level `$var:` declarations so `CALM_DARK_THEME.variables` drives runtime theme resolution; updating 4 callers in E4) |
| F-2 | E3 | BLOCKER | fixed | `s19_app/tui/app/core.py` `build_calm_dark_theme`, `inc-1/01-requirements.md`, `inc-1/graph.md` (replaced invalid `.--highlight` selector with native `block-cursor-*` and `text-disabled` in `CALM_DARK_THEME.variables`; zero `"light"` in `styles.tcss`) |
| F-3 | E3 | BLOCKER | fixed | `s19_app/tui/app/core.py` `build_calm_dark_theme`, `inc-1/graph.md` (literal hex strings + literal `variables={...}` dict in `Theme(...)` so `tui_lint` `TUI-COL-05` exits 0 with 0 unplaced) |
| F-4 | E3 | BLOCKER | fixed | `inc-1/01-requirements.md` `R-TB1.2`, `inc-1/graph.md`, `00-increments.md` (updated count from 61 to exact 83 including 22 `border-title-color`/`border-subtitle-color` literals; enforced via comment-stripped regex sweep) |
| F-5 | E3 | BLOCKER | fixed | `tests/test_b100_session_reset.py` `SNAPSHOT_EXCLUSIONS` + 4 `core.py` `self.*` guards in E4 (documenting Textual-internal `"theme"` reactive) |
| F-6 | E3 | MAJOR | fixed | `00-increments.md`, `inc-1/01-requirements.md`, `inc-1/graph.md`, `s19_app/tui/insight_style.py` (aligned on `#e66332`, 23.0 deg from `WAITING_HUMAN`, added `MAC_WARN`/`BAND_LOW`/`BAND_HIGH`/`BTN_SURFACE`, updating 3 hue/CRC tests in E4) |
| F-7 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` `R-TB1.5`/`R-TB1.6`, `inc-1/graph.md` (scoped parity check to pre-existing local `$var` and raw-hex declarations; added `"border-blurred": "#1b233a"` in `CALM_DARK_THEME.variables`) |
| F-8 | E3 | MAJOR | fixed | `00-increments.md`, `inc-1/01-requirements.md` `R-TB1.5`/`R-TB1.7`, `inc-1/graph.md` (self-contained in-repo static stylesheet check in `inc-1`, runtime zero-area guard anchored in `inc-3`, enumerated all 13 non-surface foreground cues) |
| F-9 | E3 | MINOR | fixed | `inc-1/graph.md` `_init_app_theme` (added default `= CALM_DARK_THEME_NAME` + strict `str`/strip validation with bounded escaped `repr`) |
| F-10 | E3 | MINOR | fixed | `inc-1/graph.md` (added `(T-8)` for `R-TB1.6` and `(T-9)` for `R-TB1.7` raw-hex rejection; `full`/`partial` marks tracked in `02-test-cases-*.md` at E4) |
