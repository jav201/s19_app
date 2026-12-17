# TUI Design 0.8.0 Batch 2, increment 5 graph

The prototype is this graph only, written as the differences from increment 4 (`db103bb49`), updated for E3 findings F-1 through F-8. Four source files are touched (`<= 4` budget): `s19_app/tui/screens_directionb/memory_map.py`, `s19_app/tui/screens_directionb/map_parts.py`, `s19_app/tui/screens_directionb/shared.py`, and `s19_app/tui/styles.tcss` (no edits to `screens_directionb/__init__.py` and no `safe_text` import added to `shared.py` per F-8 / `test_import_census.py`). Shared interface upgraded for Batch 2: `EmptyStatePanel` (framed 3-part CTA card mounted across empty Workspace, Memory Map, Issues, Checks, and scaffold screens). Standing-test alignment notes (explicitly surfaced per Rule #7 & F-1/F-5): (1) `test_tc656` (HLR-125) pins `#map_grid.border_subtitle == "{N} regions · ░▒▓ k"` and `test_tc664`/`test_tc665` (HLR-130) audit `#map_header` as a visible 1-line `Label` with `cell_len(line) <= widget.region.width`, so `#map_header` stays visible as a muted 1-line summary upgraded to `human_bytes(total_bytes)` while `#map_content` drops its redundant outer border (`border: none; padding: 0 1;` keeping horizontal inset `panel_w == terminal - 6` for `test_tc673` & `_MAP_STACK_MIN_WIDTH == 86`) and vertical tightening (`padding: 0 2`, `#map_stats { margin-top: 0 }`, `.db-pane { padding: 0 1 }`, `#map_grid { max-height: 9 }`, keeping `#map_detail`'s `margin-top: 1` intact) is scoped strictly to `#memory_map_panel.width-narrow` per F-1 so `#map_detail` paints visibly at `80x24` (`visible_h == 8 >= 5`) while wide `120x24` keeps `max_scroll_y >= 1` (`test_tc657`) and `80x24`/`120x30` gapless widths stay exact (`test_b77_gapless_golden`); (2) `test_b77_keys_arrows_move_focus_and_enter_inspects` (AT-B77-08, HLR-115) requires `up`/`down` on `RegionRow` to move focus ONLY until `Enter` inspects (`chain=1`), and `AT-B77-09` requires `RegionRow.BINDINGS == []`, so keyboard-driven Open-in-Hex lands on `#map_open_hex_button` (`compact=True`, `margin-top: 0` per F-2) inside `#map_detail` without mutating arrow focus-only or click-chain AC-3/4/5 semantics; (3) `_BAND_SHORT_LABELS["high/random"]` shortens from `"high/rand"` (9 chars) to `"high/rnd"` (8 chars) inside a `:<8` + `" "` + `_OPEN_IN_HEX_GLYPH` slot so every band label has a structural space before `↵` while preserving exact `40`-cell full / `35`-cell compact row widths (`test_tc660`, `test_tc673`, `test_tc674` untouched); per F-5 all 9 standing `"high/rand"` assertions/selectors across 3 non-frozen test files are updated (`tests/test_tui_map_big.py:549,3221,3237`, `tests/test_map_click_chain.py:123`, `tests/test_tui_directionb.py:3648,4667,4677,4702,4749,4926`). Architectural invariants: 0 edits to frozen engines, 0 new `S19TuiApp` `self.*` attrs, `S19TuiApp.BINDINGS == 42`, all 794 baseline `styles.tcss` rules untouched (`test_r_tb1_6`), `0` raw hexes, C-7 presentational purity & C-17 markup safety preserved.

## Nodes

MemoryMapPanel.compose
req: R-TB2.17
in: MemoryMapPanel self
out: ComposeResult yielding `#map_header`, `#map_body` (`#map_grid` + `#map_detail` holding `#map_detail_body` and `#map_open_hex_button`), and `#map_stats`
func: imports `Button` from `textual.widgets` (F-8) and appends `Button("Open in Hex", id="map_open_hex_button", compact=True, classes="hidden")` inside `#map_detail` right after `#map_detail_body` so a keyboard-only operator can Tab from the region list to open the inspected region in Workspace Hex View
examples: (T-1) `#map_open_hex_button` mounts inside `#map_detail` hidden initially (`"hidden" in btn.classes`) and becomes visible (`height == 1`, `margin.top == 0`) once `_select_region` runs
module: s19_app/tui/screens_directionb/memory_map.py

MemoryMapPanel.render_ranges
req: R-TB2.15
in: MemoryMapPanel self; Sequence[Tuple[int, int]] ranges; Sequence[bool] range_validity; Sequence[ValidationIssue] issues = (); Sequence[Mapping[str, Any]] a2l_tags = (); Sequence[EntropyWindow] entropy_windows = (); Optional[Mapping[int, int]] mem_map = None
out: None
func: formats `#map_header` summary using `human_bytes(total_bytes)` (`f"Entropy bands - {len(runs)} region(s), {human_bytes(total_bytes)} mapped"`) instead of raw integer bytes (`5376 B`), keeping the summary strictly single-line and markup-safe via `safe_text`
examples: (T-2) on the 5376-byte demo image, `#map_header` renders `"Entropy bands - 9 region(s), 5.2 KiB mapped"` (not `"5376 B"`)
module: s19_app/tui/screens_directionb/memory_map.py

MemoryMapPanel._build_band_widgets
req: R-TB2.16
in: MemoryMapPanel self; Sequence[Tuple[str, int, int]] runs; int span_start; int span_end; int bar_width
out: List[Container] `[band_bar, ruler, glance_chips, region_scroll]`
func: passes `run_bytes=[run_bytes for _band, run_bytes, _start in runs]` and `gap_before=gap_before` into `MapRuler([start for _band, _run_bytes, start in runs], span_end - 1, run_bytes=..., gap_before=...)` so the ruler shares the exact run-size and gap geometry used by `_allocate_band_widths` on `BandBar`
examples: (T-3) `#map_grid` child order remains `["BandBar", "MapRuler", "Horizontal", "ScrollableContainer"]` while `MapRuler` carries the exact run byte sizes and gap flags
module: s19_app/tui/screens_directionb/memory_map.py

MemoryMapPanel._build_region_row
req: R-TB2.15
in: MemoryMapPanel self; str band; str glyph; str token; int run_bytes; int start; int largest_region; Mapping[int, int] sym_counts; bool show_microbar
out: RegionRow row
func: passes `floor=True` to `microbar(frac, _REGION_MICROBAR_WIDTH, floor=True)` so any positive non-zero region paints at least 1 filled cell (`█`), and formats the band label in `:<8` plus an explicit space before `_OPEN_IN_HEX_GLYPH` (`f"{_BAND_SHORT_LABELS.get(band, band):<8} "` + `↵`, with `_BAND_SHORT_LABELS["high/random"] = "high/rnd"`) so every band label has a structural space before `↵` while preserving exact `40`-cell full and `35`-cell compact fixed row widths
examples: (T-4) a 64B region beside a 64KiB region emits `█░░░` (not `░░░░`), and a `high/random` row ends with `"high/rnd ↵"` (40 cells full, 35 cells compact)
module: s19_app/tui/screens_directionb/memory_map.py

MemoryMapPanel._reset_detail
req: R-TB2.17
in: MemoryMapPanel self; bool explicit = True
out: None
func: records `self._detail_cleared = explicit`, clears `_selected_cell_start`, resets `#map_detail_body` to `_DETAIL_HINT`, hides `#map_open_hex_button` (`add_class("hidden")`), and when `explicit` is True clears `#map_detail.border_title` and `.map-region-selected` on live rows (F-9)
examples: (T-5) after explicit `_reset_detail()`, `#map_open_hex_button` is hidden, `#map_detail.border_title == ""`, and 0 rows hold `.map-region-selected`
module: s19_app/tui/screens_directionb/memory_map.py

MemoryMapPanel._reapportion_width_surfaces
req: R-TB2.17
in: MemoryMapPanel self; bool retry = False
out: None
func: skips auto-selection recovery when `self._detail_cleared` is True so explicit detail resets survive post-hide layout settles and terminal resizes (F-9)
examples: (T-5b) resizing `80x24 -> 78x24` after `_reset_detail()` keeps `_selected_cell_start is None` and `#map_open_hex_button` hidden
module: s19_app/tui/screens_directionb/memory_map.py

MemoryMapPanel._rebuild_rows_for_width
req: R-TB2.17
in: MemoryMapPanel self
out: None
func: preserves `was_cleared = self._detail_cleared` across `render_ranges(...)` rebuilds when crossing the microbar threshold so explicit detail resets are never overwritten by a width-driven row rebuild (F-9)
examples: (T-5c) resizing `120x34 -> 96x34` after `_reset_detail()` keeps `_selected_cell_start is None` and `#map_open_hex_button` hidden
module: s19_app/tui/screens_directionb/memory_map.py

MemoryMapPanel._apply_auto_selection
req: R-TB2.17
in: MemoryMapPanel self; Optional[int] previous_start; bool retry = False; Optional[int] generation = None
out: None
func: returns early if `self._detail_cleared` is True so a deferred `call_after_refresh` auto-selection never stomps an intervening explicit `_reset_detail()` (F-9)
examples: (T-5d) calling `render_ranges(...)` followed immediately by `_reset_detail()` leaves selection cleared after refresh drains
module: s19_app/tui/screens_directionb/memory_map.py

MemoryMapPanel._select_region
req: R-TB2.17
in: MemoryMapPanel self; int start; int end
out: None
func: populates `#map_detail_body`, updates `#map_detail.border_title`, marks the selected `RegionRow`, and reveals `#map_open_hex_button` (`remove_class("hidden")`) so the keyboard operator can Tab to it and press Enter to open `start` in Workspace Hex View
examples: (T-6) selecting region `0x08000000` removes `"hidden"` from `#map_open_hex_button` and sets `self._selected_cell_start = 0x08000000`
module: s19_app/tui/screens_directionb/memory_map.py

MemoryMapPanel._inspector_peek_rows
req: R-TB2.15, R-TB2.17
in: MemoryMapPanel self; int reserved
out: int peek_row_count
func: computes available vertical content rows from `#map_detail.content_region.height` when `> 0` (handling both `padding: 1` wide and `padding: 0 1` narrow automatically per F-2), falling back to `detail.region.height - 4` if `detail.region.height > 0` else `_PEEK_ROWS_FALLBACK`, then subtracts `_INSPECTOR_FIELD_ROWS`, `reserved`, and `1` row for the compact zero-top-margin `#map_open_hex_button`, floored at `1`, guaranteeing an exact fixed point (`want == have`) under `height: auto` narrow regimes and strict height monotonicity (`100x30 < 120x36 < 160x48`)
examples: (T-7) at `(100, 30)`, `(120, 36)`, and `(160, 48)` peek rows stay strictly monotone (`1 <= small < medium < large`), and at narrow `80x24` / `90x30` `_recut_peek_for_height()` reaches an exact fixed point without runaway growth
module: s19_app/tui/screens_directionb/memory_map.py

MemoryMapPanel.on_button_pressed
req: R-TB2.17
in: MemoryMapPanel self; Button.Pressed event
out: None
func: intercepts `#map_open_hex_button` presses, stops the event, and when `self._selected_cell_start is not None` posts `self.OpenInHexRequested(self._selected_cell_start)` — reusing the single existing navigation message without touching `RegionRow.BINDINGS` or click-chain semantics
examples: (T-8) focusing `#map_open_hex_button` and pressing Enter posts `OpenInHexRequested(self._selected_cell_start)` and navigates to Workspace with `[ ← Map ]` active
module: s19_app/tui/screens_directionb/memory_map.py

_compute_proportional_tick_layout
req: R-TB2.16
in: Sequence[int] retained_addrs; Sequence[int] run_starts; Sequence[int] run_bytes; Sequence[bool] gap_before; int ruler_width; int label_width = _RULER_LABEL_WIDTH; int pitch = _RULER_TICK_PITCH
out: Optional[List[Tuple[int, bool]]] `(width, right_align)` per retained tick, or `None` when fallback `1fr` layout applies
func: pure helper (F-3, F-4, F-8 importing `_RULER_LABEL_WIDTH` from `.shared`): returns `None` when `not retained_addrs`, `not run_starts`, `len(run_starts) != len(run_bytes)`, `len(gap_before) != len(run_starts)`, or `ruler_width <= 0`; for `k == 1` returns `[(ruler_width, False)]` if `ruler_width >= label_width` else `None`; for `k >= 2` enforces exact domain guard `ruler_width >= (k - 1) * pitch + label_width` (else returns `None`); computes `widths = _allocate_band_widths(run_bytes, sum(gap_before), ruler_width)` and walks runs (advancing `col += _BAND_GAP_FOLD` for each gap) to map `run_offsets[run_starts[i]] = col`; anchors `pos[0] = 0` and `pos[k - 1] = ruler_width - label_width`, seeds interior `pos[i] = run_offsets.get(addr)` (returning `None` if missing), clamps forward `pos[i] = max(pos[i], pos[i - 1] + pitch)` for `i = 1..k-2` and backward `pos[i] = min(pos[i], pos[i + 1] - pitch)` for `i = k-2..1`, and emits `(pos[i + 1] - pos[i], False)` for `i < k - 1` and `(ruler_width - pos[-1], True)` for `i == k - 1` (guaranteeing `w[i] >= pitch` for `i < k - 1`, `w[-1] == label_width`, and `sum(w) == ruler_width`)
examples: (T-9) for `[1024, 512, 512]` at `ruler_width=65`, `widths=[33, 16, 16]` yields tick starts `[0, 33, 48, 57]` (tick 1 exact at 33 vs `1fr` col 16, tick 2 within 1 of 49, tick 3 flush at 57); for `[2048, 256, 256]` at `ruler_width=65`, backward clamp yields `[0, 39, 48, 57]` with zero overlap; for `k=2, ruler_width=16`, returns `None`; for `k=1, ruler_width=20`, returns `[(20, False)]`
module: s19_app/tui/screens_directionb/map_parts.py

MapRuler.__init__
req: R-TB2.16
in: MapRuler self; Sequence[int] run_starts; int last_mapped_byte; Optional[Sequence[int]] run_bytes = None; Optional[Sequence[bool]] gap_before = None
out: None
func: preserves `self._tick_addrs = sorted({*run_starts, last_mapped_byte})` unchanged, stores optional `self._run_starts`, `self._run_bytes`, `self._gap_before` (default `None`, C-26 safe for direct callers like `MapRuler([0x8000], 0x80FF)`), and tracks `self._mounted_layout` idempotence cache
examples: (T-10) `MapRuler([0x8000], 0x80FF)._tick_addrs == [0x8000, 0x80FF]` and `MapRuler([0x8000], 0x8000)._tick_addrs == [0x8000]`
module: s19_app/tui/screens_directionb/map_parts.py

MapRuler._apply_tick_layout
req: R-TB2.16
in: MapRuler self; Sequence[Static] ticks; Optional[Sequence[Tuple[int, bool]]] layout
out: None
func: applies integer `tick.styles.width` and `.map-ruler-tick-end` right-alignment when proportional `layout` is active, or resets `tick.styles.width = None` and removes `.map-ruler-tick-end` on `layout is None` fallback so `DEFAULT_CSS` `width: 1fr` resumes cleanly (F-6)
examples: (T-10b) transitioning `20 -> 16` cols on a 2-tick ruler resets both ticks to fractional `1fr` width and clears `.map-ruler-tick-end`
module: s19_app/tui/screens_directionb/map_parts.py

MapRuler._reflow_ticks
req: R-TB2.16
in: MapRuler self; int ruler_width
out: None
func: returns early if `ruler_width <= 0` (F-6); computes `retained = _retained_tick_addresses(self._tick_addrs, ruler_width)` and proportional `layout = _compute_proportional_tick_layout(...)` (when `run_bytes`/`gap_before` are present); short-circuits when `(labels, layout) == self._mounted_layout`; when `[str(t.render()) for t in mounted] == labels` (F-6), mutates `tick.styles.width` (`width` or `None` on fallback) and `tick.set_class(right_align, "map-ruler-tick-end")` IN PLACE with zero `remove_children()`/`mount()` churn; only remounts when `labels` actually changed
examples: (T-11) on `[1024, 512, 512]` at `120x34`, tick 1's `region.x` aligns within `<= 2` cols of segment 1's `region.x`, every tick has `region.width >= 8`, and resizing without elision change performs zero child remounts
module: s19_app/tui/screens_directionb/map_parts.py

EmptyStatePanel
req: R-TB2.18
in: Container subclass with `id="empty_state_panel"`, `can_focus = True`, class constant `PROMPT_TEXT`
out: Framed 3-part empty-state card composing title, guidance body, and compact class-keyed Load Firmware + Open Project CTA buttons
func: upgrades `EmptyStatePanel` from bare `Static` to `Container` keeping `id="empty_state_panel"`, `can_focus = True` by default (so `navigation.py`'s DFS focus finder lands on `EmptyStatePanel` first across all standing focus tests), and `PROMPT_TEXT` unchanged (no `safe_text` import per F-8); composes `Static("No Firmware Image Loaded", classes="empty-state-title", markup=False)`, `Static(self.PROMPT_TEXT, classes="empty-state-body", markup=False)`, and `Horizontal(Button("Load Firmware (^L)", compact=True, classes="empty-cta-load"), Button("Open Project (p)", compact=True, classes="empty-cta-project"), classes="empty-state-actions")` with ZERO static child IDs; handles `on_button_pressed` calling `event.stop()` (F-7) before defensively invoking `getattr(self.app, "action_load_file", None)` / `getattr(self.app, "action_load_project", None)`
examples: (T-12) mounting 5+ `EmptyStatePanel`s across screens raises zero `DuplicateIds`, startup focus lands on `#empty_state_panel` with visible `:focus` delta, Tab reaches `.empty-cta-load` and `.empty-cta-project` which invoke load/project dialogs without bubbling, and loading a file hides `#empty_state_panel`
module: s19_app/tui/screens_directionb/shared.py

memory_map_and_empty_state_css
req: R-TB2.15, R-TB2.16, R-TB2.17, R-TB2.18
in: Stylesheet rules appended strictly below the Batch 2 marker in `s19_app/tui/styles.tcss` (using `CALM_DARK_THEME` `$` tokens only, 0 raw hexes, 0 edits to the 794 baseline rules)
out: Single-border `#map_content` (`border: none; padding: 0 1;`), narrow-scoped vertical map compaction (`#memory_map_panel.width-narrow` per F-1 keeping wide `120x24` `max_scroll_y >= 1` and `#map_detail` `margin-top: 1` for `test_b77_gapless_golden`), muted `#map_header`, `.map-ruler-tick-end`, compact zero-margin `#map_open_hex_button` + `:focus` + `.hidden` (F-2), and framed `#empty_state_panel` + `#empty_state_panel.hidden` + `:focus` + `.empty-cta-*` + `:focus` rules (F-7)
func: appends Batch 2 Inc-5 CSS rules: `#map_content { border: none; padding: 0 1; }`, `#map_header { color: $text-muted; }`, `#memory_map_panel.width-narrow { padding: 0 2; }`, `#memory_map_panel.width-narrow #map_stats { margin-top: 0; }`, `#memory_map_panel.width-narrow .db-pane { padding: 0 1; }`, `#memory_map_panel.width-narrow #map_grid { max-height: 9; }`, `.map-ruler-tick-end { text-align: right; }`, `#map_open_hex_button { margin-top: 0; height: 1; min-width: 0; width: auto; padding: 0 1; background: $btn-surface; color: $accent-calm; }`, `#map_open_hex_button:focus { background: $accent-calm; color: $bg-base; text-style: bold underline; }`, `#map_open_hex_button.hidden { display: none; }`, `#empty_state_panel { width: 100%; height: auto; border: round $rule; background: $bg-panel; padding: 1 2; margin: 1 2; }`, `#empty_state_panel.hidden { display: none; }`, `#empty_state_panel:focus, EmptyStatePanel:focus { border: tall $accent-calm; background: $odd-row; color: $fg-base; }`, `.empty-state-title { color: $accent-calm; text-style: bold; margin-bottom: 1; }`, `.empty-state-body { color: $text-muted; margin-bottom: 1; }`, `.empty-state-actions { height: 1; width: 100%; layout: horizontal; }`, `.empty-cta-load, .empty-cta-project { height: 1; min-width: 0; padding: 0 1; margin-right: 2; background: $btn-surface; color: $accent-calm; }`, `.empty-cta-load:focus, .empty-cta-project:focus { background: $accent-calm; color: $bg-base; text-style: bold underline; }`
examples: (T-13) `#map_content` has no outer border, `#map_detail` has `visible_h >= 5` at `80x24`, `120x24` keeps `max_scroll_y >= 1`, `#map_open_hex_button:focus` and `#empty_state_panel:focus` / `.empty-cta-*:focus` show high-contrast `$accent-calm` focus cues, `#empty_state_panel.hidden` hides cleanly on load, and `test_r_tb1_6` + `tui_lint --strict` pass with 0 errors/0 warnings
module: s19_app/tui/styles.tcss
