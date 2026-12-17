# TUI Design 0.8.0 Batch 1, increment 1 graph

The prototype is this graph only, written as the differences from `main` (`4d9bef86e`). Three source files are touched: `s19_app/tui/insight_style.py`, `s19_app/tui/app/core.py`, and `s19_app/tui/styles.tcss`. Shared interfaces exported for later increments and batches: `calm_dark_tokens`, `CALM_DARK_THEME_NAME`, `build_calm_dark_theme`, `CALM_DARK_THEME`, and the 18 canonical `$` variables in `s19_app/tui/styles.tcss`.

## Nodes

calm_dark_tokens
req: R-TB1.1, R-TB1.2, R-TB1.3, R-TB1.4, R-TB1.6
in: none
out: dict[str, str] tokens
func: returns a fresh dict mapping all 18 canonical Calm Dark TCSS variable names (`accent-calm`, `bg-base`, `bg-panel`, `fg-base`, `rule`, `odd-row`, `crc-family`, `waiting-human`, `text-muted`, `ok`, `info`, `warn`, `err`, `purple`, `mac-warn`, `band-low`, `band-high`, `btn-surface`) to lowercase `#rrggbb` values sourced from `insight_style` constants; updates `CRC_FAMILY` to `"#e66332"` (`H=16.33deg`, `S=0.783`, CR `5.68/5.37/5.11` >= 4.5:1 across all three depth surfaces, exact `23.0deg` hue separation from `WAITING_HUMAN = "#e8ad3d"`); maps `text-muted` to `DGRAY` (`"#969aad"`, CR `6.89/6.52/6.21` >= 4.5:1) replacing the 3 sub-AA `#6b7280` stylesheet rules; zero Textual imports
examples: (T-1) `calm_dark_tokens()["crc-family"]` -> `"#e66332"` (CR >= 4.5:1 on `#0a0e1b`/`#0f1525`/`#131a2c`, `23.0deg` from `"#e8ad3d"`)
examples: (T-2) `calm_dark_tokens()["text-muted"]` -> `"#969aad"` (CR >= 4.5:1 on all three surface steps)
examples: (T-3) `len(calm_dark_tokens())` -> `18` (mutating returned dict does not mutate module state)
module: s19_app/tui/insight_style.py

build_calm_dark_theme
req: R-TB1.1, R-TB1.5
in: none
out: Theme theme
func: constructs the canonical `textual.theme.Theme` named `CALM_DARK_THEME_NAME` (`"calm-dark"`) with `dark=True`, `primary=HILITE`, `secondary=CYAN`, `accent=HILITE`, `foreground=VALUE`, `background=DEPTH_BG`, `surface=DEPTH_PANEL`, `panel=DEPTH_ODD_ROW`, `warning=WAITING_HUMAN`, `error=RED`, `success=GREEN`, and `variables=calm_dark_tokens()`; paired with `styles.tcss` token declarations for all 18 variables, replacement of all 61 raw `#hex` literals in selector rules, and global Calm Dark rules for `Input > .input--placeholder` (`color: $text-muted`), `DataTable > .datatable--cursor` (`background: $rule; color: $fg-base; text-style: bold`), and `ListView > ListItem.--highlight` (`background: $rule; color: $fg-base; text-style: bold`)
examples: (T-4) `build_calm_dark_theme()` -> `Theme(name="calm-dark", dark=True, background="#0a0e1b", surface="#0f1525", panel="#131a2c", primary="#91abec")` with 18 variables
examples: (T-5) `styles.tcss` selector sweep -> `0` raw hex literals outside top-level `$var:` declarations and `CR >= 4.5:1` for all 10 semantic cues on `$rule` (`#1b233a`)
module: s19_app/tui/app/core.py

_init_app_theme
req: R-TB1.1, R-TB1.7
in: S19TuiApp self; str theme_name
out: str active_theme_name
func: registers `CALM_DARK_THEME` on `self` during `S19TuiApp.__init__` right after `super().__init__()` before stylesheet parsing (`TUI-PY-09`), validates `theme_name` against `self.available_themes` (raising `ValueError` for unknown or empty theme names rather than falling back silently), sets `self.theme = theme_name`, and returns `self.theme`
examples: (T-6) `app._init_app_theme()` during `__init__` -> `"calm-dark"` registered and active before `on_mount`
examples: (T-7) `app._init_app_theme("nonexistent-theme")` -> raises `ValueError`
module: s19_app/tui/app/core.py
