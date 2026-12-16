# S19 folio plugin inc-3 graph

## Nodes

discover_sibling_a2l_files
req: R-FPLG-058, R-FPLG-059
in: Path image_path; int limit = MAX_SIBLING_A2L_CANDIDATES
out: tuple[Path,...] candidates
func: validates `Path` and strict `int` `limit`, rejects NUL paths, scans `image_path.parent` via `os.scandir` with `follow_symlinks=False` catching `(OSError, ValueError)`, and returns up to `max(0, limit)` regular non-symlink `.a2l` files sorted by lowercase filename before capping
module: s19_app/folio_plugin/widgets.py
examples: (T-19) folder with 1 regular `ecu.a2l` and 1 symlink `link.a2l` -> `(Path(".../ecu.a2l"),)`

render_heatmap_text
req: R-FPLG-050
in: ImageSnapshot? snapshot; Sequence[HeatmapBin] bins; int width; Mapping[str,str] pal; int hit_count = 0; int pin_count = 0
out: Text renderable
func: validates strict `int` width, guards non-finite density, proportionally resamples `bins` to target columns (OR overlap, sum pins/hits, max density), and renders a 2-row width-bounded host-themed Rich `Text(no_wrap=True)` Flash Heatmap with `!` overlap and `◆` pin cues plus address span and cue counts
module: s19_app/folio_plugin/widgets.py
examples: (T-20) non-empty snapshot bins with 1 hit, 1 pin, and 1 overlap at `width=60` -> 2-line Rich `Text` with `◆` and `!` markers and `cell_len <= 60`

render_nearby_card_text
req: R-FPLG-053, R-FPLG-054
in: NearbyRegion region; Mapping[str,str] pal; int width = 72
out: Text renderable
func: renders a width-bounded host-themed Rich `Text(no_wrap=True)` memory card for a Hit Lens or Stacked Nearby Region showing source badge, sanitized label, target hex address (or `no addr` when negative), `OK`/`GAP`/`OVERLAP` cue, optional A2L decoded raw/physical/unit/out-of-limits line, and responsive 16/8/4-byte aligned hex + ASCII rows colored via theme-neutral `byte_class` tokens
module: s19_app/folio_plugin/widgets.py
examples: (T-21) A2L `NearbyRegion` with `status="OK"` and `physical_value="50.0"` -> Rich `Text` containing `[A2L]`, `OK`, `50.0`, and aligned hex + ASCII rows

QueryEditor._on_key
req: R-FPLG-051, R-FPLG-056
in: QueryEditor self; Key event
out: None result
func: keeps `tab_behavior="focus"` and intercepts `ctrl+enter`, `ctrl+j`, `f5`, and `ctrl+r` without calling `super()._on_key` to emit `QueryEditor.RunRequested` while allowing `?`, `r`, `a`, and all Design 1 query text to type normally inside `CappedTextArea`
module: s19_app/folio_plugin/widgets.py
examples: (T-22) typing `?`, `r`, `a` inside `QueryEditor` inserts literal characters; pressing `ctrl+enter` posts `RunRequested`

FlashHeatmapBar.update_heatmap
req: R-FPLG-050
in: FlashHeatmapBar self; ImageSnapshot? snapshot; Sequence[HeatmapBin] bins; int hit_count = 0; int pin_count = 0
out: None result
func: stores latest heatmap inputs and renders `render_heatmap_text` using current widget width and resolved host palette, re-rendering automatically on resize
module: s19_app/folio_plugin/widgets.py
examples: (T-23) `bar.update_heatmap(snap, bins, hit_count=2, pin_count=1)` -> updates widget renderable cleanly

NotationCheatStrip.compose_strip
req: R-FPLG-056
in: NotationCheatStrip self
out: Text strip
func: builds the always-visible single-row host-themed cheat strip from `inline_notation_strip()` directly beneath the Query List editor
module: s19_app/folio_plugin/widgets.py
examples: (T-24) `strip.compose_strip()` -> single-line Rich `Text` containing `t:`, `g:`, `r:`, `r!:`, `h:`, `0x`, `a:`, `#`, and `?`

NotationGuideModal.compose
req: R-FPLG-057
in: NotationGuideModal self
out: ComposeResult widgets
func: renders centered modal displaying every `NotationHint` row from `build_notation_guide()` plus active inspector shortcuts and dismisses cleanly on `Esc`, `?`, or `q`
module: s19_app/folio_plugin/widgets.py
examples: (T-25) pushing `NotationGuideModal` displays all 9 guide entries (`txt`..`label`) and pressing `Esc` dismisses with `None`

A2LPickerModal.compose
req: R-FPLG-059
in: A2LPickerModal self
out: ComposeResult widgets
func: renders centered modal listing up to 50 safe sibling non-symlink `.a2l` candidates as Rich `Text` prompts mapped to original `Path` objects alongside manual path input joined without `.resolve()`, `[Attach]` (with input-over-list precedence and empty no-op), `[Detach]`, and `[Cancel]`, returning `("attach", path)`, `("detach", None)`, or `("cancel", None)`
module: s19_app/folio_plugin/widgets.py
examples: (T-26) selecting a sibling `.a2l` option and pressing Attach dismisses with `("attach", chosen_path)`

S19InspectorScreen.on_mount
req: R-FPLG-048, R-FPLG-049, R-FPLG-050, R-FPLG-056, R-FPLG-058, R-FPLG-060
in: S19InspectorScreen self
out: None result
func: captures host app reference for safe worker teardown, applies resolved host palette styling, initializes the inline NotationCheatStrip, and launches a generation-gated off-UI-thread worker loading `load_image_snapshot` and sibling `.a2l` discovery (auto-loading a single sibling `.a2l` or reporting multi-sibling count without guessing, auto-running pending `initial_query`, and displaying sanitized Rich-Text error banners on load failure)
module: s19_app/folio_plugin/screen.py
examples: (T-27) mounting `S19InspectorScreen` on a valid `.s19` with 1 sibling `.a2l` populates header, heatmap, cheat strip, and auto-loaded A2L index off the UI thread

S19InspectorScreen.action_run_query
req: R-FPLG-051, R-FPLG-052, R-FPLG-053, R-FPLG-054
in: S19InspectorScreen self
out: None result
func: increments `_query_gen` (or queues `_pending_query_run` while initial load is in flight), launches an off-UI-thread worker executing `parse_query_lines` + `run_query_list` + `extract_nearby_region` for the active hit lens, discards stale lower-generation results, populates Master Hit Table with Rich `Text` cells, updates Live Hit Lens on row selection, asynchronously refreshes all Stacked Nearby Region Cards simultaneously, updates Flash Heatmap, and updates the per-line status/diagnostic strip
module: s19_app/folio_plugin/screen.py
examples: (T-28) running a multi-line query with `txt`, `hex`, `0xADDR`, `a:Eng_*`, and a syntax error populates hit table, live hit lens, stacked nearby cards, and status diagnostics cleanly

S19InspectorScreen.action_cycle_radius
req: R-FPLG-055
in: S19InspectorScreen self
out: None result
func: advances `active_radius` cyclically through `(16, 32, 64, 128)`, updates the toolbar and footer radius label immediately, and when `snapshot` and `last_result` are present re-extracts existing `nearby_regions` and the active hit via `extract_nearby_region` off the UI thread under `_query_gen` gating to refresh both Live Hit Lens and Stacked Nearby Region Cards
module: s19_app/folio_plugin/screen.py
examples: (T-29) cycling radius from 32 steps through 64 -> 128 -> 16 -> 32 updating nearby cards

S19InspectorScreen.action_show_guide
req: R-FPLG-057
in: S19InspectorScreen self
out: None result
func: pushes `NotationGuideModal` themed with resolved host palette onto the active app screen stack
module: s19_app/folio_plugin/screen.py
examples: (T-30) pressing `F1` or `?` (outside editor focus) opens `NotationGuideModal`

S19InspectorScreen.action_open_a2l_picker
req: R-FPLG-059, R-FPLG-060
in: S19InspectorScreen self
out: None result
func: pushes `A2LPickerModal` with safe sibling `.a2l` candidates; on attach loads `load_a2l_index` off the UI thread (showing sanitized error while keeping firmware snapshot on failure) and automatically re-runs the active query; on detach clears A2L and re-runs
module: s19_app/folio_plugin/screen.py
examples: (T-31) attaching a valid `.a2l` via picker resolves pending `a:` rules into Stacked Nearby Region Cards; attaching a missing `.a2l` shows error while preserving firmware snapshot

S19InspectorScreen.action_close_inspector
req: R-FPLG-061
in: S19InspectorScreen self
out: None result
func: dismisses `S19InspectorScreen` returning strict `bool` `False` without mutating any file on disk
module: s19_app/folio_plugin/screen.py
examples: (T-32) pressing `Esc` dismisses `S19InspectorScreen` with result `False`

S19FolioPlugin.open_screen
req: R-FPLG-046, R-FPLG-047
in: S19FolioPlugin self; Path path; Mapping[str,str] pal
out: object? screen
func: checks `is_supported_image_path(path)` returning None without importing `textual`, `s19_app.tui`, or `folio` on non-Path, NUL, empty-suffix, or unsupported paths; for lexically supported paths lazily imports and returns `S19InspectorScreen(path=path, pal=pal)` without mutating `pal` or importing `folio`
module: s19_app/folio_plugin/__init__.py
examples: (T-33) `create_plugin().open_screen(Path("fw.s19"), pal)` -> `S19InspectorScreen` instance; `open_screen(Path("fw.bin"), pal)` -> `None` with zero `textual` import

## Edges

S19FolioPlugin.open_screen ──▶ is_supported_image_path
S19FolioPlugin.open_screen ──▶ S19InspectorScreen.on_mount
S19InspectorScreen.on_mount ──▶ load_image_snapshot
S19InspectorScreen.on_mount ──▶ discover_sibling_a2l_files
S19InspectorScreen.on_mount ──▶ load_a2l_index
S19InspectorScreen.on_mount ──▶ FlashHeatmapBar.update_heatmap
S19InspectorScreen.on_mount ──▶ NotationCheatStrip.compose_strip
S19InspectorScreen.action_run_query ──▶ parse_query_lines
S19InspectorScreen.action_run_query ──▶ run_query_list
S19InspectorScreen.action_run_query ──▶ extract_nearby_region
S19InspectorScreen.action_run_query ──▶ FlashHeatmapBar.update_heatmap
S19InspectorScreen.action_run_query ──▶ render_nearby_card_text
S19InspectorScreen.action_cycle_radius ──▶ extract_nearby_region
S19InspectorScreen.action_cycle_radius ──▶ render_nearby_card_text
S19InspectorScreen.action_show_guide ──▶ NotationGuideModal.compose
S19InspectorScreen.action_open_a2l_picker ──▶ discover_sibling_a2l_files
S19InspectorScreen.action_open_a2l_picker ──▶ A2LPickerModal.compose
S19InspectorScreen.action_open_a2l_picker ──▶ load_a2l_index
S19InspectorScreen.action_open_a2l_picker ──▶ S19InspectorScreen.action_run_query
FlashHeatmapBar.update_heatmap ──▶ render_heatmap_text
render_heatmap_text ──▶ resolve_palette
render_nearby_card_text ──▶ resolve_palette
render_nearby_card_text ──▶ sanitize_query_label
NotationCheatStrip.compose_strip ──▶ inline_notation_strip
NotationGuideModal.compose ──▶ build_notation_guide
