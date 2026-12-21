# TUI Design 0.8.0 Batch 1, increment 1 graph

The prototype is this graph only, written as the differences from `main` (`4d9bef86e`), updated for E3 findings F-1 through F-10. Three source files are touched: `s19_app/tui/insight_style.py`, `s19_app/tui/app/core.py`, and `s19_app/tui/styles.tcss`. Shared interfaces exported for later increments and batches: `calm_dark_tokens`, `CALM_DARK_THEME_NAME`, `build_calm_dark_theme`, `CALM_DARK_THEME`, and the 18 Calm Dark theme variables resolved dynamically in `s19_app/tui/styles.tcss`.

## Nodes

calm_dark_tokens
req: R-TB1.1, R-TB1.2, R-TB1.3, R-TB1.4, R-TB1.6
in: none
out: dict[str, str] tokens
func: defines module constants `CRC_FAMILY = "#e66332"` (`H=16.33deg`, `S=0.783`, CR `5.68/5.37/5.11` >= 4.5:1 on `#0a0e1b`/`#0f1525`/`#131a2c`, `23.0deg` rounded from `WAITING_HUMAN = "#e8ad3d"`), `MAC_WARN = "#d9a35b"`, `BAND_LOW = "#5fb98a"`, `BAND_HIGH = "#e06c75"`, `BTN_SURFACE = "#1a2340"`, and `CALM_DARK_THEME_NAME = "calm-dark"`; returns a fresh dict of all 18 canonical Calm Dark variable names (`accent-calm`, `bg-base`, `bg-panel`, `fg-base`, `rule`, `odd-row`, `crc-family`, `waiting-human`, `text-muted`, `ok`, `info`, `warn`, `err`, `purple`, `mac-warn`, `band-low`, `band-high`, `btn-surface`) mapped to lowercase `#rrggbb` strings sourced from `insight_style` constants (`text-muted` -> `DGRAY = "#969aad"` replacing the 3 sub-AA `#6b7280` rules); zero Textual imports
examples: (T-1) `calm_dark_tokens()["crc-family"]` -> `"#e66332"` (CR `5.68/5.37/5.11` >= 4.5:1, `23.0deg` from `"#e8ad3d"`)
examples: (T-2) `calm_dark_tokens()["text-muted"]` -> `"#969aad"` and mounted `.band-constant`/`.issue-related`/`.check-linkage` resolve to `#969aad`
examples: (T-3) `len(calm_dark_tokens())` -> `18` with exact key set matching `CALM_DARK_THEME.variables` and copy-mutating safety
examples: (T-8) semantic baseline parity check against `4d9bef86e:s19_app/tui/styles.tcss` -> 100% of pre-existing local `$var` and raw-hex selector rules resolve to identical Calm Dark hex except `#c9562b -> #e66332` and `#6b7280 -> #969aad`
module: s19_app/tui/insight_style.py

build_calm_dark_theme
req: R-TB1.1, R-TB1.2, R-TB1.5
in: none
out: Theme theme
func: constructs the canonical `textual.theme.Theme` using literal `#rrggbb` strings and a literal `variables={...}` dict (so `tui_lint.py` `TUI-COL-05` audits it cleanly with 0 unplaced/errors): `name="calm-dark"`, `dark=True`, `primary="#91abec"`, `secondary="#7dd3fc"`, `accent="#91abec"`, `foreground="#e9e9e9"`, `background="#0a0e1b"`, `surface="#0f1525"`, `panel="#131a2c"`, `warning="#e8ad3d"`, `error="#fd8383"`, `success="#54efae"`, and `variables` containing all 18 Calm Dark tokens plus Textual 8.2.8 native cursor/placeholder/border/key-bar keys (`block-cursor-background="#1b233a"`, `block-cursor-foreground="#e9e9e9"`, `block-cursor-text-style="bold"`, `block-cursor-blurred-background="#1b233a"`, `block-cursor-blurred-foreground="#e9e9e9"`, `block-cursor-blurred-text-style="none"`, `text-disabled="#969aad"`, `border-blurred="#1b233a"`, `footer-key-foreground="#7dd3fc"`); paired with `styles.tcss` removing top-level shadowing `$var: #hex;` declarations (so runtime theme switching actually re-resolves every `$var` in `styles.tcss`), tokenizing all 83 selector raw hexes (61 standard color properties + 22 `border-title-color`/`border-subtitle-color`), and introducing zero `"light"` substrings in `styles.tcss`
examples: (T-4) `build_calm_dark_theme()` -> `Theme(name="calm-dark", dark=True)` passing `tui_lint --strict` with 0 errors/warnings/unplaced and exact parity with `calm_dark_tokens()`
examples: (T-5) mounted `S19TuiApp` `ListView` focused item paints `#e9e9e9` on `#1b233a` bold, `DataTable` cursor paints `#e9e9e9` on `#1b233a`, `Input` placeholder paints `#969aad`, unfocused `Input` border paints `#1b233a`, all 13 non-surface foreground tokens clear CR >= 4.5:1 on `#1b233a`, and comment-stripped `styles.tcss` contains 0 raw `#rrggbb` literals
module: s19_app/tui/app/core.py

_init_app_theme
req: R-TB1.1, R-TB1.7
in: S19TuiApp self; str theme_name = CALM_DARK_THEME_NAME
out: str active_theme_name
func: registers `CALM_DARK_THEME` on `self` inside `S19TuiApp.__init__` right after `super().__init__()` before stylesheet parsing (`TUI-PY-09`); validates `isinstance(theme_name, str)` and `theme_name.strip() == theme_name` and `theme_name in self.available_themes`, raising `ValueError` with a bounded/escaped `repr` (truncated to <= 64 chars) on invalid, empty, whitespace, or unregistered theme names; assigns `self.theme = theme_name` (overriding any `TEXTUAL_THEME` env var deterministically) and returns `self.theme`
examples: (T-6) `app._init_app_theme()` during `S19TuiApp.__init__` (even with `TEXTUAL_THEME=textual-light`) -> `"calm-dark"` active before `on_mount` and switching to a probe theme live-updates `$bg-base`
examples: (T-7) `app._init_app_theme("nonexistent-theme")`, `app._init_app_theme("")`, `app._init_app_theme("   ")`, `app._init_app_theme(None)` -> each raises `ValueError` with bounded escaped message
examples: (T-9) in-repo static raw-hex detector given CSS with a selector `#abcdef` literal -> reports offending line and fails check
module: s19_app/tui/app/core.py
