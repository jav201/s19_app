# TUI Design 0.8.0 Batch 4, increment 4 graph

The prototype is this graph only, written against commit `66743305e` and revised after dual-family E3 design & security review (`gemini-4-neon` `d916625a` + `claude-sonnet-5-5`, folding all BLOCKER/MAJOR/MINOR findings F-1..F-12 before implementation). Exactly three source files are touched (`<= 4` budget): `s19_app/tui/crc_designer_view.py`, `s19_app/tui/window_help.py`, and `s19_app/tui/styles.tcss`. Zero frozen core engines are modified, `S19TuiApp.BINDINGS == 42` stays intact, `0` new `S19TuiApp` `self.*` attributes are added, `crc_kernel.PRESETS` stays strictly read-only, `mem_map` stays strictly read-only (US-V8), and all standing CRC Designer widget contracts (`Select` IDs, `Switch` AT-214/TC-510/TC-514, `#crc_top_right == ["crc_warnings_group"]`, `_RECOMPUTE_SURFACE_IDS` AT-219 `markup=False` census, zero `"crc-hero"`/`"crc_live_verify"` strings in `styles.tcss`) are preserved.

Measured live CRC Designer geometry & focus probes (verified empirically):
- Entry focus: `pilot.press("0")` lands focus directly on `#crc_designer_panel` (`CrcDesignerPanel`) from both Workspace and Rail (`_FOCUS_TARGETS["crc_designer"] == "crc_designer_panel"`), so panel-owned `]`/`[`/`alt+s`/`alt+l` fire immediately on entry without jumping to Flow Execution, while `check_action()` returns `self._is_visible_active()` so a hidden/modal-covered panel lets `]` bubble cleanly to `S19TuiApp`.
- Desktop `120x34` (`panel.height = 30`, `panel_bot = 31`) & `200x44` (`panel.height = 40`, `panel_bot = 41`): `Select(..., compact=True)` on all 6 selectors, shortening `"Store endianness"` -> `"Endianness"` (1 row instead of 2), `margin-bottom: 0` on `#crc_designer_help`, `#crc_hero_row`, `.crc-field-group`, `#crc_coverage_window` desktop `padding: 0 1; min-height: 5; max-height: 6;`, `#crc_coverage_preview { max-height: 4; }`, and `#crc_form_status { max-height: 2; }` keep `#crc_json_preview` visibly above the fold (`json_preview.region.y + 3 <= panel.region.bottom`) at `120x34` and full-preview visible at `200x44`.
- Column width & Reflection row (`120x30` & `120x34`): `#crc_bench_c1 { width: 13fr; }`, `#crc_bench_c2 { width: 11fr; }`, `#crc_bench_c3 { width: 10fr; }`; `#crc_reflection_row .crc-field-label { width: 11; }`; `.crc-field-switch { padding: 0; }` targeting `> .switch--slider` and `.-on > .switch--slider` in Calm Dark tokens (`$text-muted` / `$accent-calm`); `.crc-field-input { width: 1fr; }` with `max-width`-only size classes (`crc-in-xs: 10`, `crc-in-hex: 22`, `crc-in-wide: 48`) -> `0` horizontal clipping across all 4 sizes (`child.region.right <= row.region.right`).
- Narrow `80x24` & `104x30`: `#workspace_body.width-narrow #crc_coverage_window { min-height: 5; max-height: 6; padding: 0 1; }` gives 3+ inner rows so bar + concat/fill + `store <HEX>  ✓/✗/◐/○` (<= 60 chars even for 64-bit CRC mismatch) stay unclipped with 0 wraps.

## Nodes

CrcDesignerPanel.BINDINGS
req: R-TB4.15
in: none
out: list[Binding]
func: class-level list declaring 4 panel-owned bindings (`alt+s` `"Save template"`, `alt+l` `"Load template"`, `left_square_bracket` `"Preset -"`, `right_square_bracket` `"Preset +"`, all `show=False`) in exact order matching `WINDOW_KEYS["crc_designer"]` and TC-B97-69
examples: (T-1) `CrcDesignerPanel.BINDINGS` exposes `alt+s`, `alt+l`, `left_square_bracket`, `right_square_bracket` with non-empty descriptions
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel.compose
req: R-TB4.13, R-TB4.14
in: none
out: ComposeResult
func: composes `#crc_designer_help`, `#crc_form_status` (`Static("", id="crc_form_status", markup=False, classes="crc-form-status hidden")`), `#crc_hero_row` (`#crc_coverage_window` + `#crc_top_right` holding `#crc_warnings_group` alone), `#crc_bench` (3 columns with `compact=True` `#crc_preset_select` and 5 compact enum `Select`s, `Endianness` 1-row label, `max-width`-classed inputs, and `#crc_reflection_row` holding `#crc_field_refin` / `#crc_field_refout` `Switch`es each paired with `markup=False` `Static` badge `#crc_refin_state` / `#crc_refout_state` keeping `row.query(Label) == ["Reflection", "in", "out"]`), and `#crc_json_preview_group`
examples: (T-2) all 6 `Select`s carry `compact=True`; Reflection row keeps exact `Label` list `["Reflection", "in", "out"]` plus `[on]`/`[off]` `Static` badges; `#crc_form_status` is `markup=False` and member of `_RECOMPUTE_SURFACE_IDS`
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel._text_row
req: R-TB4.13
in: str label; str field_id; str value; str placeholder; str size_class
out: Horizontal
func: builds a labelled `OsClipboardInput` row attaching optional `max-width` `size_class` (`crc-in-xs`, `crc-in-hex`, `crc-in-wide`) alongside `crc-field-input` (`width: 1fr`) so inputs never overflow narrow columns or stretch unboundedly at `200x44`
examples: (T-3) `_text_row("Width (bits)", "crc_field_width", "32", size_class="crc-in-xs")` attaches `crc-in-xs` to `#crc_field_width`; `#crc_field_store_width` uses `"auto"` placeholder
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel._select_row
req: R-TB4.13
in: str label; str field_id; tuple[str, ...] values
out: Horizontal
func: builds a labelled 1-row `Select(..., compact=True, allow_blank=False, id=field_id)` row seeded to `values[0]`
examples: (T-4) `_select_row("Join gaps", "crc_coverage_join", JOIN_VALUES)` composes a 1-row compact `Select` with `value == "concat"`
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel._sync_reflection_badges
req: R-TB4.14
in: Optional[bool] refin; Optional[bool] refout
out: None
func: updates `#crc_refin_state` and `#crc_refout_state` (`markup=False` `Static`s) to `"[on]"` or `"[off]"` with `.crc-toggle-on` class synced to each `Switch`'s boolean value (safe no-op on `NoMatches` mid-mount)
examples: (T-5) `refin=True, refout=False` renders `"[on]"` with `.crc-toggle-on` on `#crc_refin_state` and `"[off]"` without `.crc-toggle-on` on `#crc_refout_state`
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel._is_dirty_from_baseline
req: R-TB4.14
in: CrcAlgorithm algo
out: Optional[str]
func: compares `algo` core parameters (`width`, `poly`, `init`, `refin`, `refout`, `xorout`, `check` — excluding template `name` so renaming for save does not fight parameter edits) against `self._baseline_algo` (updated on seed, preset apply, template load, and template save); returns `self._baseline_label` when any parameter differs, else `None`
examples: (T-6) unchanged seed or freshly loaded/saved template returns `None`; changing `xorout` to `0x00000000` returns `"CRC-32/ISO-HDLC"`
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel._is_visible_active
req: R-TB4.15
in: none
out: bool
func: returns `True` iff `self.is_mounted`, `self.app.screen is self.screen`, and every ancestor in `self.ancestors_with_self` has `display is not False`, `"hidden" not in anc.classes`, and `anc.styles.display != "none"` (SR2-1 guard)
examples: (T-7) returns `True` on active CRC Designer screen with no modal; `False` when unmounted, hidden on Workspace, or covered by a `ModalScreen`
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel.check_action
req: R-TB4.15
in: str action; tuple[object, ...] parameters
out: Optional[bool]
func: gates `("save_template", "load_template", "prev_preset", "next_preset")` on `self._is_visible_active()` so a hidden or modal-covered CRC Designer never swallows `]` or other bindings from `S19TuiApp`
examples: (T-8) when `#screen_crc_designer` is hidden, `check_action("next_preset", ())` returns `False`, allowing `]` to route to Flow Execution
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel._step_preset
req: R-TB4.15
in: int delta
out: None
func: guards `_is_visible_active()`, skips when `self.app.focused` is an `Input` or `OptionList` or any `Select` in `self.query(Select)` has `.expanded`; resolves `idx = names.index(cur) if cur in names else 0` safely (handling `Select.NULL` or custom names); updates `preset_select.value = target.name` inside `with preset_select.prevent(Select.Changed):`, populates via `with self.prevent(Input.Changed, Switch.Changed): self._apply_algorithm(target)`, and calls `self._recompute()` exactly once
examples: (T-9) `_step_preset(+1)` from `PRESETS[0]` selects `PRESETS[1]` incrementing `designer_recomputes()` by exactly 1; `_step_preset(-1)` wraps to `PRESETS[-1]`; no-op while focused in `#crc_field_name`, with an expanded `Select`, hidden, or behind a modal
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel.action_save_template
req: R-TB4.15
in: none
out: None
func: guards `_is_visible_active()` and delegates to `_save_template()` when `alt+s` fires (including while an `Input` like `#crc_load_path` holds focus)
examples: (T-10) pressing `alt+s` on visible CRC Designer saves `<name>.crc.json` and updates `#crc_loadsave_status`; ignored when hidden or covered by modal
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel.action_load_template
req: R-TB4.15
in: none
out: None
func: guards `_is_visible_active()` and delegates to `_load_template()` when `alt+l` fires (including while `#crc_load_path` holds focus)
examples: (T-11) pressing `alt+l` on visible CRC Designer loads `#crc_load_path` (or reports missing path); ignored when hidden or covered by modal
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel.action_prev_preset
req: R-TB4.15
in: none
out: None
func: delegates to `_step_preset(-1)` on `[`
examples: (T-12) pressing `[` outside text widgets steps to the previous preset in `PRESETS`
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel.action_next_preset
req: R-TB4.15
in: none
out: None
func: delegates to `_step_preset(+1)` on `]`
examples: (T-13) pressing `]` outside text widgets steps to the next preset in `PRESETS`
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel._apply_algorithm
req: R-TB4.14
in: CrcAlgorithm algo
out: None
func: populates all algorithm fields and `store_width` from `algo`, records `self._baseline_algo = algo` and `self._baseline_label = algo.name`, and calls `_sync_reflection_badges(algo.refin, algo.refout)`
examples: (T-14) applying `CRC-16/CCITT-FALSE` (`refin=False, refout=False`) updates both badges to `"[off]"` and resets dirty baseline
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel.on_switch_changed
req: R-TB4.14
in: Switch.Changed event
out: None
func: calls `_sync_reflection_badges()` and `_recompute()` whenever `#crc_field_refin` or `#crc_field_refout` toggles
examples: (T-15) toggling `#crc_field_refin` from `True` to `False` immediately flips `#crc_refin_state` to `"[off]"`
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel._compute_coverage
req: R-TB4.16
in: CrcAlgorithm algo
out: Optional[_CoverageRun]
func: takes one local `mem_map` snapshot per call, computes the shared `_CoverageRun`, and on non-refused valid runs with `1 <= target.store_width <= 8` and `target.output_address >= 0`, reads `tuple(mem_map.get(target.output_address + i) for i in range(target.store_width))` read-only (never mutating `mem_map`, never storing `mem_map` on `self`) into `stored_image_span: Optional[tuple[Optional[int], ...]]` on the local `_CoverageRun`
examples: (T-16) all-mapped span populates `tuple[int, ...]`; partial span carries ints and `None`s; unmapped span carries all `None`s; `mem_map` is identical before and after
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel._render_coverage_window
req: R-TB4.16
in: Optional[_CoverageRun] run
out: Text
func: renders the 3-line coverage hero (glyph bar, concat/fill, store bytes) and on non-refused runs appends the 4-state U4 comparison onto the store line via `Text.append` (never `from_markup`): `"  ○ unmapped"` (`DGRAY`) when all span entries are `None`, `"  ◐ partial <HH/-- ...>"` (`YELLOW`) when partially mapped, `"  ✓ match"` (`GREEN`) when all mapped and `bytes(span) == store_bytes`, or `"  ✗ img <HEX>"` (`RED`) when all mapped and different (<= 60 chars even for 64-bit mismatch at `80x24`); refusal branch returns before emitting store bytes
examples: (T-17) matching bytes emit `"✓ match"`; differing bytes emit `"✗ img 00 00 00 00"` (endianness-sensitive); partial span emits `"◐ partial 76 -- -- --"`; unmapped emits `"○ unmapped"`; abort refusal emits no store bytes
module: s19_app/tui/crc_designer_view.py

CrcDesignerPanel._recompute
req: R-TB4.14
in: none
out: None
func: resolves all 7 `_RECOMPUTE_SURFACE_IDS` (including `#crc_form_status`) FIRST so `AT-219` early-return gate stays exact, then syncs reflection badges; on `ValueError` truncates `str(exc)[:80]`, updates `#crc_form_status` via plain `str` + `.crc-status-error` (unhiding it) with concise `✗ INVALID` / `—` placeholders on other surfaces (zero 4x spam, C-17 literal safe); on valid parameters sets plain `str` `"Modified (differs from <baseline>)"` + `.crc-status-dirty` when `_is_dirty_from_baseline(algo)` is non-None, else clears `#crc_form_status` and adds `.hidden`
examples: (T-18) typing hostile `"[bold]ZZZ[/]"` into `#crc_field_poly` renders literal bounded error once in `#crc_form_status` (`spans == []`, not repeated in preview/coverage/window); valid dirty edit shows `.crc-status-dirty`; pristine seed/load/save hides `#crc_form_status`
module: s19_app/tui/crc_designer_view.py

WINDOW_KEYS
req: R-TB4.15
in: none
out: Mapping[str, Tuple[KeyEntry, ...]]
func: registers the 4 owned CRC Designer shortcuts (`alt+s`, `alt+l`, `left_square_bracket`, `right_square_bracket`, all `owner="#crc_designer_panel"`) under `WINDOW_KEYS["crc_designer"]` so KeyBar row 2 and `?` Help modal paint them automatically with zero hex literals in `window_help.py`
examples: (T-19) `[e.key for e in WINDOW_KEYS["crc_designer"]] == ["alt+s", "alt+l", "left_square_bracket", "right_square_bracket"]`
module: s19_app/tui/window_help.py

b4_crc_designer_compact_css
req: R-TB4.13, R-TB4.14
in: styles.tcss append-only rules
out: CSS rules
func: compacts CRC Designer vertical chrome (`margin-bottom: 0` on `#crc_designer_help`, `#crc_hero_row`, `.crc-field-group`; desktop `#crc_coverage_window` `padding: 0 1; min-height: 5; max-height: 6;`; `#crc_coverage_preview { max-height: 4; }`; `#crc_form_status { max-height: 2; }` + `#crc_form_status.hidden { display: none; }`), widens desktop `#crc_bench_c1` (`13fr`/`11fr`/`10fr`), sets narrow `#crc_coverage_window` `min-height: 5; max-height: 6;`, sets `.crc-field-input { width: 1fr; }` with `max-width` size classes (`10`/`22`/`48`), styles `.crc-field-switch` (`padding: 0`) and `> .switch--slider` / `.-on > .switch--slider` in Calm Dark (`$text-muted`/`$accent-calm`, never verdict green), styles `#crc_reflection_row .crc-field-label { width: 11; }` and `.crc-toggle-state`, with zero raw hexes and zero retired selector names
examples: (T-20) `#crc_json_preview` sits visibly inside `panel.region` at `120x34` & `200x44`, zero clipped row children across all 4 sizes, `AT-213`/`AT-214`/`TC-510`/`TC-513` pass, `tui_lint --strict` reports `0E/0W`
module: s19_app/tui/styles.tcss
