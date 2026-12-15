# Shared interfaces — folio-s19-plugin inc-3

Pinned contracts owned by `inc-3`, consuming `inc-1` (`query.py`, `engine.py`) and `inc-2` (`dossier.py`) read-only. Zero dependency on `folio`; `s19_app.folio_plugin.__init__` keeps `textual` and `s19_app.tui` strictly lazy inside `S19FolioPlugin.open_screen` after `is_supported_image_path(path)` succeeds. All public classes/functions follow `PROJECT_RULES.md` docstrings (`Summary -> Args -> Returns -> Raises -> Data Flow -> Dependencies -> Example`) and Python 3.11+ typing (`from __future__ import annotations`).

## File Ownership (E4 parallel groups)

- **Group A (`widgets`)**: `s19_app/folio_plugin/widgets.py`
- **Group B (`screen_entry`)**: `s19_app/folio_plugin/screen.py`, `s19_app/folio_plugin/__init__.py`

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
- `#s19-header`: 1-row summary header (`S19 INSPECTOR · <filename> · <fmt> · <rec> · <CRC> · <bytes> · A2L: ...`)
- `#s19-heatmap`: `FlashHeatmapBar` (2-row Top Flash Heatmap)
- `#s19-query-editor`: `QueryEditor` (subclass of `CappedTextArea` — Multi-Line Unified Query List)
- `#s19-toolbar`: action bar holding `#s19-btn-run`, `#s19-btn-radius`, `#s19-btn-a2l`, `#s19-btn-guide`, `#s19-btn-close`
- `#s19-cheat-strip`: `NotationCheatStrip` (always-visible 1-row inline cheat strip from `inline_notation_strip()`)
- `#s19-status-strip`: 1-row query execution summary + first syntax/`NO_A2L`/truncation/error diagnostic
- `#s19-hit-table`: `DataTable` (Master Hit Table: columns `Ln`, `Kind`, `Address`, `Label`, `Match`, `Context`)
- `#s19-hit-lens`: `Static` (Live Hit Lens rendered via `render_nearby_card_text`)
- `#s19-nearby-scroll`: `VerticalScroll` (Stacked Nearby Region Cards container holding `#s19-nearby-empty` or mounted `Static` card widgets `.s19-nearby-card`)
- `#s19-footer`: 1-row keybinding bar

### `NotationGuideModal` (`s19_app/folio_plugin/widgets.py`)
- `#s19-guide-box`: outer centered modal container
- `#s19-guide-body`: `Static` or `VerticalScroll` rendering every row of `build_notation_guide()` plus active keybindings
- `#s19-guide-close`: `Button` dismissing modal

### `A2LPickerModal` (`s19_app/folio_plugin/widgets.py`)
- `#s19-a2l-box`: outer centered modal container
- `#s19-a2l-list`: `OptionList` listing discovered safe sibling `.a2l` candidates (up to 50)
- `#s19-a2l-input`: `Input` for manual `.a2l` path (resolved relative to firmware file's parent directory when relative)
- `#s19-a2l-btn-attach`, `#s19-a2l-btn-detach`, `#s19-a2l-btn-cancel`: action buttons
- Dismiss payload: `tuple[Literal["attach", "detach", "cancel"], Path | None]`

## Public API Signatures

### Group A (`s19_app/folio_plugin/widgets.py`)

- `discover_sibling_a2l_files(image_path: Path, *, limit: int = MAX_SIBLING_A2L_CANDIDATES) -> tuple[Path, ...]`
  - Scans `image_path.parent` using `os.scandir` with `follow_symlinks=False`, returning regular non-symlink `.a2l` files (case-insensitive suffix, no NUL bytes), sorted deterministically by `name.lower()`, capped at `max(0, limit)`; returns `()` cleanly on any `OSError` / non-`Path` input.
- `render_heatmap_text(snapshot: ImageSnapshot | None, bins: Sequence[HeatmapBin], width: int, pal: Mapping[str, str], *, hit_count: int = 0, pin_count: int = 0) -> Text`
  - Pure Rich `Text(no_wrap=True)` renderer (2 lines, every line `cell_len <= max(MIN_HEATMAP_RENDER_WIDTH, width)`, zero `Style.link`/`Style.meta`, styled strictly via resolved host `pal` `#RRGGBB` tokens):
    - Line 1: density bar across `bins` using proportional fill glyphs (`·`, `░`, `▒`, `▓`, `█`), highlighting overlap bins (`!`, `alert`), pinned bins (`◆`, `accent`), hit bins (`ready`/`source`), and coverage bins (`dim`/`track`).
    - Line 2: address span (`0xSTART .. 0xEND`) + compact cue counts (`hits`, `◆ pins`, `!OVL`) or empty-image message when `snapshot` is None or empty.
- `render_nearby_card_text(region: NearbyRegion, pal: Mapping[str, str], *, width: int = 72) -> Text`
  - Pure Rich `Text(no_wrap=True)` renderer for BOTH Live Hit Lens (`source_kind == "hit"`) and Stacked Nearby Region Cards (`source_kind in ("addr", "a2l")`), styled strictly via resolved host `pal` `#RRGGBB` tokens (theme-neutral `byte_class` mapping working on dark AND light themes, zero `Style.link`/`Style.meta`, every string sanitized via `sanitize_query_label`):
    - Card header: `[HIT]` / `[ADDR]` / `[A2L]` source tag, sanitized `region.label`, `0x{target_addr:08X}`, `OK` (`ready`) / `GAP` (`warn`) / `OVERLAP` (`alert`) badge, radius cue `+-{region.radius}B`.
    - Optional A2L decoded line (when `region.a2l_symbol is not None`): `decode_type`, `raw=...`, `phys=... <unit>`, `conversion_status`, plus `[OUT-OF-LIMITS]` (`warn`) and `[OVERLAP]` (`alert`) badges when flagged.
    - 16-byte aligned rows (or compact 8-byte rows when `width < 58`) showing hex bytes + printable ASCII preview (`..` for `None` gaps, target bytes highlighted on `accent`/`selected`, overlap bytes highlighted on `alert`, zero/ff/ctrl/ascii/high mapped to resolved `pal` tokens).
- `class QueryEditor(CappedTextArea)`:
  - Emits nested `QueryEditor.RunRequested(Message)` on `ctrl+enter` / `f5` / `ctrl+r`; never blocks `?`, `r`, `a` text input.
- `class FlashHeatmapBar(Static)`:
  - `update_heatmap(self, snapshot: ImageSnapshot | None, bins: Sequence[HeatmapBin], *, hit_count: int = 0, pin_count: int = 0) -> None`
- `class NotationCheatStrip(Static)`:
  - Renders single-row `inline_notation_strip()` styled with resolved host `pal` tokens.
- `class NotationGuideModal(ModalScreen[None])`:
  - Centered modal displaying every `NotationHint` from `build_notation_guide()` plus active inspector shortcuts; binds `escape`, `question_mark`, and `q` to `dismiss(None)`.
- `class A2LPickerModal(ModalScreen[tuple[Literal["attach", "detach", "cancel"], Path | None]])`:
  - Centered modal showing sibling `.a2l` candidates (`OptionList`), manual path `Input`, `[Attach]`, `[Detach]`, and `[Cancel]`; `Esc` dismisses with `("cancel", None)`.

### Group B (`s19_app/folio_plugin/screen.py` and `s19_app/folio_plugin/__init__.py`)

- `class S19InspectorScreen(ModalScreen[bool])`:
  - `__init__(self, path: Path, pal: Mapping[str, str] | None = None, *, initial_query: str = "") -> None`
    - Stores `self._path = path`, `self._pal = resolve_palette(pal)` (read-only, never mutates caller `pal`), `self._radius = DEFAULT_NEARBY_RADIUS`, monotonic `_load_gen`, `_query_gen`, `_a2l_gen` counters.
  - Bindings:
    - `Binding("escape", "close_inspector", "Close", priority=True)` (dismisses with `False` when no child modal is active)
    - `Binding("f5", "run_query", "Run", priority=True)`
    - `Binding("ctrl+r", "run_query", "Run", priority=True)`
    - `Binding("f1", "show_guide", "Guide", priority=True)`
    - `Binding("ctrl+l", "open_a2l_picker", "A2L", priority=True)`
    - `Binding("ctrl+b", "cycle_radius", "Radius", priority=True)`
    - Non-priority single-key bindings (ignored while focus is inside `TextArea` / `Input`): `question_mark` (`show_guide`), `r` (`cycle_radius`), `a` (`open_a2l_picker`).
  - Public/testable state & actions:
    - `snapshot: ImageSnapshot | None` (read-only property)
    - `a2l_index: A2LIndex | None` (read-only property)
    - `last_result: QueryRunResult | None` (read-only property)
    - `active_radius: int` (read-only property)
    - `action_run_query()`, `action_cycle_radius()`, `action_show_guide()`, `action_open_a2l_picker()`, `action_close_inspector()`
  - Dynamic inline theme styling applied from `self._pal` so dark (`corgi`, `darkside`) and light (`ledger`) host palettes render with crisp contrast.
  - Zero file writes, zero export controls.
- `S19FolioPlugin.open_screen(self, path: Path, pal: Mapping[str, str]) -> Any`:
  - Returns `None` immediately when `not is_supported_image_path(path)` (ZERO imports!).
  - Lazily executes `from .screen import S19InspectorScreen` and returns `S19InspectorScreen(path=path, pal=pal)`.

## Standing Law Constraints

- Never import `folio` anywhere in `s19_app/folio_plugin/`.
- Never define `safe_text` or `_CONTROL_SCRUB` and never import `s19_app.utils.safe_text` or `s19_app.render.format` (`tests/test_import_census.py`).
- Importing `s19_app.folio_plugin`, calling `create_plugin()`, `matches()`, `render_dossier()`, or `open_screen(non_supported_path, pal)` MUST NOT import `textual` or `s19_app.tui` (`R-FPLG-045`, `R-FPLG-047`).
- Every untrusted string displayed in Textual widgets MUST pass through `sanitize_query_label` and be rendered as `Rich Text` (zero Textual/Rich markup parsing on file-derived strings!).
