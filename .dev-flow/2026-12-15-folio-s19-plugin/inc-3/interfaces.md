# Shared interfaces — folio-s19-plugin inc-3

Pinned contracts owned by `inc-3`, consuming `inc-1` (`query.py`, `engine.py`) and `inc-2` (`dossier.py`) read-only. Zero dependency on `folio`; `s19_app.folio_plugin.__init__` keeps `textual` and `s19_app.tui` strictly lazy inside `S19FolioPlugin.open_screen` after `is_supported_image_path(path)` succeeds. All public classes/functions follow `PROJECT_RULES.md` docstrings (`Summary -> Args -> Returns -> Raises -> Data Flow -> Dependencies -> Example`) and Python 3.11+ typing (`from __future__ import annotations`).

## File Ownership (E4 parallel groups)

- **Group A (`widgets`)**: `s19_app/folio_plugin/widgets.py`
- **Group B (`screen_entry`)**: `s19_app/folio_plugin/screen.py`, `s19_app/folio_plugin/__init__.py`
- **Test files updated at E4 integration**: `tests/test_folio_plugin_screen.py` (new), `tests/test_folio_plugin_dossier.py` (update `test_r_fplg_044_open_screen_returns_none_without_raising` and `test_r_fplg_045_execute_plugin_operations_no_forbidden_modules` for wired `open_screen` per E3 `F-1`), `tests/test_id_registry.py` (bump `EXPECTED_SCANNED_TEST_FILES` from `440` to `441` per E3 `F-8`).

*(Total: 3 source files, `<= 4` budget.)*

## Constants

### `s19_app/folio_plugin/widgets.py`

```python
NEARBY_RADIUS_PRESETS: tuple[int, ...] = (16, 32, 64, 128)
MAX_SIBLING_A2L_CANDIDATES: int = 50
MAX_NEARBY_CARDS_RENDERED: int = 200
MAX_HEATMAP_RENDER_WIDTH: int = 256
MIN_HEATMAP_RENDER_WIDTH: int = 16
```

## Widget & Modal IDs (stable test & UI contract)

### `S19InspectorScreen` (`s19_app/folio_plugin/screen.py`)
- `#s19-modal-box`: outer bordered modal container
- `#s19-header`: 1-row summary header (`S19 INSPECTOR · <filename> · <fmt> · <rec> · <CRC> · <bytes> · A2L: ...`) rendered as `rich.text.Text(no_wrap=True)`; truthful CRC badge MUST mirror `dossier.py` (`CRC OK` in `ready` iff `error_count == 0 and record_count > 0`, `CRC N/A` on zero-record images, `CRC <n> ERR` on checksum errors, non-CRC parse errors surfaced alongside `CRC OK` in `warn`)
- `#s19-heatmap`: `FlashHeatmapBar` (2-row Top Flash Heatmap)
- `#s19-query-editor`: `QueryEditor` (subclass of `CappedTextArea` — Multi-Line Unified Query List)
- `#s19-toolbar`: action bar holding `#s19-btn-run`, `#s19-btn-radius`, `#s19-btn-a2l`, `#s19-btn-guide`, `#s19-btn-close` (any dynamic button label MUST be a `rich.text.Text` instance)
- `#s19-cheat-strip`: `NotationCheatStrip` (always-visible 1-row inline cheat strip from `inline_notation_strip()`)
- `#s19-status-strip`: 1-row query execution summary + first syntax/`NO_A2L`/truncation/error diagnostic rendered as `rich.text.Text(no_wrap=True)`
- `#s19-hit-table`: `DataTable` (Master Hit Table: columns `Ln`, `Kind`, `Address`, `Label`, `Match`, `Context`; EVERY cell passed to `add_row` MUST be a `rich.text.Text(..., no_wrap=True)` object so bracketed strings like `[/invalid]` never raise `MarkupError`)
- `#s19-hit-lens`: `Static` (Live Hit Lens rendered via `render_nearby_card_text`)
- `#s19-nearby-scroll`: `VerticalScroll` (Stacked Nearby Region Cards container keeping `#s19-nearby-empty` permanently mounted and toggling its `.display`, while asynchronously removing and batch-mounting `.s19-nearby-card` `Static` widgets under generation gating to prevent Textual `DuplicateIds`)
- `#s19-footer`: 1-row keybinding bar rendered as `rich.text.Text(no_wrap=True)`

### `NotationGuideModal` (`s19_app/folio_plugin/widgets.py`)
- `#s19-guide-box`: outer centered modal container
- `#s19-guide-body`: `Static` or `VerticalScroll` rendering every row of `build_notation_guide()` plus active keybindings
- `#s19-guide-close`: `Button` dismissing modal

### `A2LPickerModal` (`s19_app/folio_plugin/widgets.py`)
- `#s19-a2l-box`: outer centered modal container
- `#s19-a2l-list`: `OptionList` listing discovered safe sibling `.a2l` candidates (up to 50); each `Option` prompt MUST be `rich.text.Text(sanitize_query_label(p.name), no_wrap=True)` keyed by index back to the original unsanitized `Path` in `self._candidates`
- `#s19-a2l-input`: `Input` for manual `.a2l` path (joined strictly via `image_path.parent / Path(raw)` when relative — NEVER call `Path.resolve()`, so symlink components stay intact for `load_a2l_index`'s `O_NOFOLLOW` check)
- `#s19-a2l-btn-attach`, `#s19-a2l-btn-detach`, `#s19-a2l-btn-cancel`: action buttons
- Dismiss payload: `tuple[Literal["attach", "detach", "cancel"], Path | None]`

## Public API Signatures

### Group A (`s19_app/folio_plugin/widgets.py`)

- `discover_sibling_a2l_files(image_path: Path, *, limit: int = MAX_SIBLING_A2L_CANDIDATES) -> tuple[Path, ...]`
  - Validates `issubclass(type(image_path), Path)`, rejects embedded NUL in `os.fspath(image_path)`, enforces strict `type(limit) is int` (rejecting `bool`), scans `image_path.parent` using `os.scandir` with `entry.is_file(follow_symlinks=False)` catching `(OSError, ValueError)`, returning regular non-symlink `.a2l` files (case-insensitive suffix, no NUL bytes), sorted deterministically by `entry.name.lower()` BEFORE capping at `max(0, limit)`; returns `()` cleanly on any invalid input or scan error.
- `render_heatmap_text(snapshot: ImageSnapshot | None, bins: Sequence[HeatmapBin], width: int, pal: Mapping[str, str], *, hit_count: int = 0, pin_count: int = 0) -> Text`
  - Pure Rich `Text(no_wrap=True)` renderer (2 lines, every line `cell_len <= target_cols`, zero `Style.link`/`Style.meta`, styled strictly via resolved host `pal` `#RRGGBB` tokens):
    - Validates `type(width) is int` (rejecting `bool`/non-int -> falls back to `MIN_HEATMAP_RENDER_WIDTH`), clamps `target_cols = max(MIN_HEATMAP_RENDER_WIDTH, min(MAX_HEATMAP_RENDER_WIDTH, width))` (handles pre-layout `width=0` safely).
    - Guards non-finite `density` (`NaN`/`inf` -> `0.0`).
    - Resamples/merges `bins` proportionally to `target_cols` when `len(bins) != target_cols` (OR-ing `has_overlap`, summing `pin_count` and `hit_count`, taking max finite `density`, with cue priority `!` > `◆` > hit > density) so cues across the entire address span survive every terminal width.
    - Line 1: density bar across resampled bins using proportional fill glyphs (`·`, `░`, `▒`, `▓`, `█`), highlighting overlap bins (`!`, `alert`), pinned bins (`◆`, `accent`), hit bins (`ready`/`source`), and coverage bins (`dim`/`track`).
    - Line 2: address span (`0xSTART .. 0xEND`) + compact cue counts (`hits`, `◆ pins`, `!OVL`) or empty-image message when `snapshot` is None or empty.
- `render_nearby_card_text(region: NearbyRegion, pal: Mapping[str, str], *, width: int = 72) -> Text`
  - Pure Rich `Text(no_wrap=True)` renderer for BOTH Live Hit Lens (`source_kind == "hit"`) and Stacked Nearby Region Cards (`source_kind in ("addr", "a2l")`), styled strictly via resolved host `pal` `#RRGGBB` tokens (theme-neutral `byte_class` mapping working on dark AND light themes, zero `Style.link`/`Style.meta`, every string sanitized via `sanitize_query_label`, every rendered line `cell_len <= max(28, eff_width)`):
    - Enforces strict `type(width) is int` (rejecting `bool`/non-int -> falls back to `72`), clamps `eff_width = max(28, width)`.
    - Card header: `[HIT]` / `[ADDR]` / `[A2L]` source tag, sanitized `region.label`, `0x{target_addr:08X}` when `target_addr >= 0` or literal `no addr` when `target_addr < 0` (NEVER `0x-0000001`), `OK` (`ready`) / `GAP` (`warn`) / `OVERLAP` (`alert`) badge, radius cue `+-{region.radius}B`.
    - Optional A2L decoded line (when `region.a2l_symbol is not None`): `decode_type`, `raw=...`, `phys=... <unit>`, `conversion_status`, plus `[OUT-OF-LIMITS]` (`warn`) and `[OVERLAP]` (`alert`) badges when flagged.
    - Responsive aligned byte rows derived from exact cell math (`11` cells address + `3*N - 1` hex + `2` gap + `N` ASCII): 16 bytes/row when `eff_width >= 76`, 8 bytes/row when `44 <= eff_width < 76`, 4 bytes/row when `eff_width < 44`; emits `(no bytes in window)` when `region.cells` is empty. Target bytes highlighted on `accent`/`selected`, overlap bytes on `alert`, zero/ff/ctrl/ascii/high mapped to resolved `pal` tokens (`..` for `None` gaps).
- `class QueryEditor(CappedTextArea)`:
  - Keeps `tab_behavior = "focus"` so keyboard users can `Tab` out of the editor.
  - Overrides `_on_key` WITHOUT calling `super()._on_key(event)` (Textual auto-dispatches MRO `_on_key` handlers; calling `super()` would double every character), stopping `ctrl+enter`, `ctrl+j`, `f5`, and `ctrl+r` and emitting nested `QueryEditor.RunRequested(Message)` for standalone callers while never blocking `?`, `r`, `a` text input.
- `class FlashHeatmapBar(Static)`:
  - `update_heatmap(self, snapshot: ImageSnapshot | None, bins: Sequence[HeatmapBin], *, hit_count: int = 0, pin_count: int = 0) -> None` (clamps pre-layout `width=0` cleanly and re-renders on resize).
- `class NotationCheatStrip(Static)`:
  - Renders single-row `inline_notation_strip()` styled with resolved host `pal` tokens.
- `class NotationGuideModal(ModalScreen[None])`:
  - Centered modal displaying every `NotationHint` from `build_notation_guide()` plus active inspector shortcuts; binds `escape`, `question_mark`, and `q` to `dismiss(None)`.
- `class A2LPickerModal(ModalScreen[tuple[Literal["attach", "detach", "cancel"], Path | None]])`:
  - Centered modal showing sibling `.a2l` candidates (`OptionList` with Rich `Text` prompts keyed to original `Path` objects), manual path `Input`, `[Attach]`, `[Detach]`, and `[Cancel]`; `Esc` dismisses with `("cancel", None)`.
  - Attach precedence: non-empty stripped `#s19-a2l-input` wins over highlighted `#s19-a2l-list` option; relative manual paths join strictly via `image_path.parent / Path(raw)` without calling `.resolve()`; embedded NUL or `(ValueError, OSError)` shows sanitized inline error without dismissing; clicking `[Attach]` when both input and candidate selection are empty is a safe no-op (NEVER emits `("attach", None)`). Supports `Input.Submitted` and `OptionList.OptionSelected`.

### Group B (`s19_app/folio_plugin/screen.py` and `s19_app/folio_plugin/__init__.py`)

- `class S19InspectorScreen(ModalScreen[bool])`:
  - `__init__(self, path: Path, pal: Mapping[str, str] | None = None, *, initial_query: str = "") -> None`
    - Stores `self._path = path`, `self._pal = resolve_palette(pal)` (read-only, never mutates caller `pal`), `self._radius = DEFAULT_NEARBY_RADIUS`, monotonic `_load_gen`, `_query_gen`, `_a2l_gen` counters, `_pending_query_run: bool`, and `_host_app` captured on mount.
  - Bindings:
    - `Binding("escape", "close_inspector", "Close", priority=True)` (dismisses with `False` when no child modal is active)
    - `Binding("f5", "run_query", "Run", priority=True)`
    - `Binding("ctrl+r", "run_query", "Run", priority=True)`
    - `Binding("ctrl+enter", "run_query", "Run", priority=True)` (intercepts before `QueryEditor._on_key` with zero double-run and works from any focus)
    - `Binding("ctrl+j", "run_query", "Run", priority=True, show=False)` (non-Kitty Linux/xterm/tmux fallback)
    - `Binding("f1", "show_guide", "Guide", priority=True)`
    - `Binding("ctrl+l", "open_a2l_picker", "A2L", priority=True)`
    - `Binding("ctrl+b", "cycle_radius", "Radius", priority=True)`
    - Non-priority single-key bindings (ignored while focus is inside `TextArea` / `Input`): `question_mark` (`show_guide`), `r` (`cycle_radius`), `a` (`open_a2l_picker`).
  - Lifecycle, worker teardown & generation-gating contracts:
    - Capture `self._host_app = self.app` in `on_mount`; cancel active workers in `on_unmount`; check `worker.is_cancelled`, `self.is_mounted`, and monotonic `_load_gen` / `_a2l_gen` / `_query_gen` before updating any widget; guard `call_from_thread` and widget lookups against `(NoActiveAppError, RuntimeError, NoMatches, ScreenStackError)`.
    - `initial_query` seeds `#s19-query-editor`; if `action_run_query()` runs while initial load is in flight (or `initial_query.strip()` is non-empty on mount), set `_pending_query_run = True`, display `"Loading image..."` in `#s19-status-strip`, and auto-run as soon as `snapshot` finishes loading (and re-run when auto-loaded single-sibling `.a2l` finishes unless superseded by manual `_a2l_gen`); if load failed (`snapshot is None`), keep sanitized load error and do not invoke `run_query_list`.
    - Live Hit Lens updates on `DataTable.RowHighlighted` / `DataTable.RowSelected` by calling `extract_nearby_region(snapshot, target_addr=hit.address, target_len=hit.length, radius=self._radius, source_kind="hit", label=hit.label or hit.matched_text, rule_line=hit.rule_line)` and rendering via `render_nearby_card_text`.
    - `action_cycle_radius()` advances `active_radius` cyclically through `(16, 32, 64, 128)`, updates toolbar (`#s19-btn-radius`) and `#s19-footer` immediately even when `snapshot` or `last_result` is `None`, and -- when `snapshot` and `last_result` are present -- re-extracts all existing `last_result.nearby_regions` (preserving `rule_line`, `source_kind`, `label`, `target_addr`, `target_len`, `a2l_symbol`) off the UI thread under `_query_gen` gating, updates `last_result`, refreshes `.s19-nearby-card` widgets asynchronously (keeping `#s19-nearby-empty` mounted and toggling `.display`), and refreshes `#s19-hit-lens` for the active hit row.
  - Public/testable state & actions:
    - `snapshot: ImageSnapshot | None` (read-only property)
    - `a2l_index: A2LIndex | None` (read-only property)
    - `last_result: QueryRunResult | None` (read-only property)
    - `active_radius: int` (read-only property)
    - `action_run_query()`, `action_cycle_radius()`, `action_show_guide()`, `action_open_a2l_picker()`, `action_close_inspector()`
  - Dynamic inline theme styling applied from `self._pal` so dark (`corgi`, `darkside`) and light (`ledger`) host palettes render with crisp contrast. `DEFAULT_CSS` uses layout-only rules (NEVER references `folio`-only `$ground`/`$ink`/etc. CSS variables).
  - Zero file writes, zero export controls.
- `S19FolioPlugin.open_screen(self, path: Path, pal: Mapping[str, str]) -> Any`:
  - Returns `None` immediately when `not is_supported_image_path(path)` (ZERO `textual`, `s19_app.tui`, or `folio` imports!).
  - For lexically supported firmware paths (including missing `.s19`/`.hex` files), lazily executes `from .screen import S19InspectorScreen` and returns `S19InspectorScreen(path=path, pal=pal)` without mutating `pal` and without importing `folio`.

## Standing Law Constraints

- Never import `folio` anywhere in `s19_app/folio_plugin/`.
- Never define `safe_text` or `_CONTROL_SCRUB` and never import `s19_app.utils.safe_text` or `s19_app.render.format` (`tests/test_import_census.py`).
- Never reference `folio`-only CSS variables (`$ground`, `$ink`, `$dim`, `$source`, `$ready`, `$alert`, `$track`, `$selected`) inside `DEFAULT_CSS`; apply all resolved host palette colors via `.styles` or Rich `Style` objects so `S19InspectorScreen` mounts cleanly in both `FolioApp` and standalone `textual.app.App`.
- Importing `s19_app.folio_plugin`, calling `create_plugin()`, `matches()`, `render_dossier()`, or `open_screen(non_supported_path, pal)` MUST NOT import `textual`, `s19_app.tui`, or `folio` (`R-FPLG-045`, `R-FPLG-047`).
- Every untrusted string displayed in Textual widgets (`DataTable.add_row` cells, `OptionList` prompts, `Static.update`, dynamic `Button` labels) MUST pass through `sanitize_query_label` and be passed as `rich.text.Text` with zero `Style.link`/`Style.meta` (zero Rich markup parsing on file-derived strings!).
- Bump `EXPECTED_SCANNED_TEST_FILES` (`440 -> 441`) in `tests/test_id_registry.py` and keep zero unregistered `AT-`/`TC-` tokens across all new files.
