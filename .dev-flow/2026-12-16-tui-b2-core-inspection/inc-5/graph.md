# TUI Design 0.8.0 Batch 2, increment 5 graph

The prototype is this graph only, written as the differences from increment 4 (`db103bb49`). Four source files are touched (`<= 4` budget): `s19_app/tui/screens_directionb/memory_map.py`, `s19_app/tui/screens_directionb/map_parts.py`, `s19_app/tui/screens_directionb/shared.py`, and `s19_app/tui/styles.tcss`. Shared interface upgraded for Batch 2: `EmptyStatePanel` (framed 3-part CTA card mounted across empty Workspace, Memory Map, Issues, Checks, and scaffold screens). Standing-test alignment notes (explicitly surfaced per Rule #7): (1) `test_tc656` (HLR-125) pins `#map_grid.border_subtitle == "{N} regions · ░▒▓ k"` and `test_tc664`/`test_tc665` (HLR-130) audit `#map_header` as a visible 1-line `Label` with `cell_len(line) <= widget.region.width`, so `#map_header` stays visible as a muted 1-line summary upgraded to `human_bytes(total_bytes)` while `#map_content` drops its redundant outer border (`border: none; padding: 0 1;` keeping horizontal inset `panel_w == terminal - 6` for `test_tc673` & `_MAP_STACK_MIN_WIDTH == 86`) and narrow vertical padding compacts `#map_grid` (`max-height: 9`) so `#map_detail` paints visibly at `80x24`; (2) `test_b77_keys_arrows_move_focus_and_enter_inspects` (AT-B77-08, HLR-115) explicitly requires `up`/`down` on `RegionRow` to move focus ONLY until `Enter` inspects (`chain=1`), and `AT-B77-09` requires `RegionRow.BINDINGS == []`, so keyboard-driven Open-in-Hex lands on `#map_open_hex_button` (`compact=True`) inside `#map_detail` (reusing the existing CSS selector at `styles.tcss:1158`) without mutating arrow focus-only or click-chain AC-3/4/5 semantics; (3) `_BAND_SHORT_LABELS["high/random"]` shortens from `"high/rand"` (9 chars) to `"high/rnd"` (8 chars) inside a `:<8` + `" "` + `_OPEN_IN_HEX_GLYPH` slot so every band label has a structural space before `↵` while preserving exact `40`-cell full / `35`-cell compact row widths (`test_tc660`, `test_tc673`, `test_tc674` untouched, updating only the 2 `"high/rand"` literal checks in `test_tc659`). Architectural invariants: 0 edits to frozen engines, 0 new `S19TuiApp` `self.*` attrs, `S19TuiApp.BINDINGS == 42`, all 794 baseline `styles.tcss` rules untouched (`test_r_tb1_6`), `0` raw hexes, C-7 presentational purity & C-17 markup safety preserved.

## Nodes

MemoryMapPanel.compose
req: R-TB2.17
in: MemoryMapPanel self
out: ComposeResult yielding `#map_header`, `#map_body` (`#map_grid` + `#map_detail` holding `#map_detail_body` and `#map_open_hex_button`), and `#map_stats`
func: appends `Button("Open in Hex", id="map_open_hex_button", compact=True, classes="hidden")` inside `#map_detail` right after `#map_detail_body` so a keyboard-only operator can Tab from the region list to open the inspected region in Workspace Hex View
examples: (T-1) `#map_open_hex_button` mounts inside `#map_detail` hidden initially (`"hidden" in btn.classes`) and becomes visible (`height == 1`) once `_select_region` runs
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
func: passes `floor=True` to `microbar(frac, _REGION_MICROBAR_WIDTH, floor=True)` so any positive non-zero region paints at least 1 filled cell (`█`), and formats the band label in `:<8` plus an explicit space before `_OPEN_IN_HEX_GLYPH` (`f"{_BAND_SHORT_LABELS.get(band, band):<8} "` + `↵`) so every band label including `high/rnd` has a structural space before `↵` while preserving exact `40`-cell full and `35`-cell compact fixed row widths
examples: (T-4) a 64B region beside a 64KiB region emits `█░░░` (not `░░░░`), and a `high/random` row ends with `"high/rnd ↵"` (40 cells full, 35 cells compact)
module: s19_app/tui/screens_directionb/memory_map.py

MemoryMapPanel._reset_detail
req: R-TB2.17
in: MemoryMapPanel self
out: None
func: clears `_selected_cell_start`, resets `#map_detail_body` to `_DETAIL_HINT`, and hides `#map_open_hex_button` (`add_class("hidden")`) so no stale action button remains active when no region is selected
examples: (T-5) after `_reset_detail()`, `"hidden" in panel.query_one("#map_open_hex_button").classes`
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
func: computes available vertical content rows from `#map_detail.content_region.height` (falling back to `region.height - 4` before layout, or `_PEEK_ROWS_FALLBACK` when `height <= 0`) minus `_INSPECTOR_FIELD_ROWS`, `reserved`, and `1` row for the compact `#map_open_hex_button`, floored at `1`, preserving strict height monotonicity (`100x30 < 120x36 < 160x48`) and avoiding vertical overflow
examples: (T-7) at `(100, 30)`, `(120, 36)`, and `(160, 48)` peek rows stay strictly monotone (`1 <= small < medium < large`) and fit inside `#map_detail` alongside `#map_open_hex_button`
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
func: pure helper mapping each run start to its exact column offset from `_allocate_band_widths(run_bytes, sum(gap_before), ruler_width)` (advancing by `_BAND_GAP_FOLD` for each gap), anchoring tick 0 at `0` and the final tick at `ruler_width - label_width`, clamping forward and backward so every adjacent pair is spaced by at least `pitch` (`9`) and every tick receives width `>= label_width` (`8`) with `sum(widths) == ruler_width`; returns `None` when `ruler_width < len(retained_addrs) * label_width` or inputs are empty/mismatched so out-of-domain rulers fall back cleanly to `1fr`
examples: (T-9) for `run_starts=[0x0, 0x1000, 0x2000]`, `run_bytes=[2048, 256, 256]`, `gap_before=[False, False, False]`, `ruler_width=60`, tick 0 gets width matching segment 0 (~46 cols) so tick 1 starts right under segment 1 instead of col 20
module: s19_app/tui/screens_directionb/map_parts.py

MapRuler.__init__
req: R-TB2.16
in: MapRuler self; Sequence[int] run_starts; int last_mapped_byte; Optional[Sequence[int]] run_bytes = None; Optional[Sequence[bool]] gap_before = None
out: None
func: preserves `self._tick_addrs = sorted({*run_starts, last_mapped_byte})` unchanged and stores optional `self._run_starts`, `self._run_bytes`, `self._gap_before` (default `None`, C-26 safe for direct callers like `MapRuler([0x8000], 0x80FF)`) and `self._mounted_layout` idempotence cache
examples: (T-10) `MapRuler([0x8000], 0x80FF)._tick_addrs == [0x8000, 0x80FF]` and `MapRuler([0x8000], 0x8000)._tick_addrs == [0x8000]`
module: s19_app/tui/screens_directionb/map_parts.py

MapRuler._reflow_ticks
req: R-TB2.16
in: MapRuler self; int ruler_width
out: None
func: computes `retained = _retained_tick_addresses(self._tick_addrs, ruler_width)` and optional proportional `layout = _compute_proportional_tick_layout(...)`; compares `(labels, layout)` against `self._mounted_layout` so steady-state resize performs zero remount churn; mounts `.map-ruler-tick` `Static` widgets applying `tick.styles.width = width` (and `.map-ruler-tick-end` right-alignment when `right_align` is True) whenever proportional layout is active
examples: (T-11) on a skewed 3-run bar at `120x34`, tick 1's `region.x` aligns within `<= 2` cols of segment 1's `region.x` and every tick has `region.width >= 8`
module: s19_app/tui/screens_directionb/map_parts.py

EmptyStatePanel
req: R-TB2.18
in: Container subclass with `id="empty_state_panel"`, `can_focus = True`, class constant `PROMPT_TEXT`
out: Framed 3-part empty-state card composing title, guidance body, and compact class-keyed Load Firmware + Open Project CTA buttons
func: upgrades `EmptyStatePanel` from bare `Static` to `Container` keeping `id="empty_state_panel"`, `can_focus = True` by default (so `navigation.py`'s DFS focus finder lands on `EmptyStatePanel` first across all standing focus tests), and `PROMPT_TEXT` unchanged; composes `Static("No Firmware Image Loaded", classes="empty-state-title", markup=False)`, `Static(self.PROMPT_TEXT, classes="empty-state-body", markup=False)`, and `Horizontal(Button("Load Firmware (^L)", compact=True, classes="empty-cta-load"), Button("Open Project (p)", compact=True, classes="empty-cta-project"), classes="empty-state-actions")` with ZERO static child IDs (preventing `DuplicateIds` across multi-screen composition); handles `on_button_pressed` calling `self.app.action_load_file()` / `self.app.action_load_project()` cleanly
examples: (T-12) mounting 5+ `EmptyStatePanel`s across screens raises zero `DuplicateIds`, startup focus lands on `#empty_state_panel` with visible `:focus` delta, and Tab reaches `.empty-cta-load` and `.empty-cta-project` which trigger load/project dialogs
module: s19_app/tui/screens_directionb/shared.py

memory_map_and_empty_state_css
req: R-TB2.15, R-TB2.16, R-TB2.17, R-TB2.18
in: Stylesheet rules appended strictly below the Batch 2 marker in `s19_app/tui/styles.tcss` (using `CALM_DARK_THEME` `$` tokens only, 0 raw hexes, 0 edits to the 794 baseline rules)
out: Single-border `#map_content` (`border: none; padding: 0 1;`), compact vertical map padding & narrow `#map_grid` cap (`max-height: 9`) keeping `#map_detail` visible at `80x24`, proportional `.map-ruler-tick-end` alignment, compact `#map_open_hex_button` + `:focus` cue, and framed 3-part `#empty_state_panel` + `.empty-cta-*` + `:focus` cues
func: appends Batch 2 Inc-5 rules for Memory Map single-border cockpit layout, `#map_open_hex_button` compact & `:focus` styling, `.map-ruler-tick-end`, and framed `#empty_state_panel` card and CTA button `:focus` deltas
examples: (T-13) `#map_content` has no outer border, `#map_detail` is visible at `80x24`, `#map_open_hex_button:focus` and `.empty-cta-load:focus` show high-contrast `$accent-calm` focus cues, and `test_r_tb1_6` + `tui_lint --strict` pass with 0 errors/0 warnings
module: s19_app/tui/styles.tcss

