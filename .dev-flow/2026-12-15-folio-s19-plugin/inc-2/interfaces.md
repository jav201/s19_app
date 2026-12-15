# Shared interfaces — folio-s19-plugin inc-2

Pinned contracts owned by `inc-2`, consuming `inc-1` (`s19_app.folio_plugin.engine` and `s19_app.folio_plugin.query`) read-only and consumed by `inc-3` (`screen.py`, `widgets.py`). Zero imports of `folio`, `textual`, or `s19_app.tui`. All public functions/methods follow `PROJECT_RULES.md` docstrings (`Summary -> Args -> Returns -> Raises -> Data Flow -> Dependencies -> Example`) and Python 3.11+ typing (`from __future__ import annotations`).

## File Ownership (E4)

- **Group A (`dossier_plugin`)**: `s19_app/folio_plugin/dossier.py`, `s19_app/folio_plugin/__init__.py`, `pyproject.toml` (3 source files, `<= 4` budget).

## Constants

### `s19_app/folio_plugin/dossier.py`

```python
MIN_DOSSIER_WIDTH: int = 20
MAX_DOSSIER_LINES: int = 40
MAX_DOSSIER_FILE_BYTES: int = 8388608       # 8 MiB fast-triage cap
DEFAULT_DOSSIER_MAX_SEGMENTS: int = 6
DEFAULT_DOSSIER_MAX_ASCII: int = 4
DEFAULT_DOSSIER_HEAD_BYTES: int = 16

DEFAULT_PALETTE: Mapping[str, str]  # MappingProxyType with 12 validated #RRGGBB defaults:
# ground="#0D0D0D", panel="#1A1A1A", elevated="#242424", ink="#F2F2F2",
# dim="#A0A0A0", accent="#FF8A3D", source="#5CB8E4", ready="#7BC96F",
# warn="#FFB000", alert="#FF5C5C", track="#3A3A3A", selected="#2D2118"
```

### `s19_app/folio_plugin/__init__.py`

```python
PLUGIN_API_VERSION: int = 1
PLUGIN_ID: str = "s19"
PLUGIN_LABEL: str = "S19 Inspector"
PLUGIN_EXTENSIONS: tuple[str, ...] = SUPPORTED_IMAGE_EXTENSIONS
```

## Public API Signatures

### `s19_app/folio_plugin/dossier.py`

- `resolve_palette(pal: Mapping[str, str] | None = None) -> Mapping[str, str]`
  - Returns a read-only `MappingProxyType` holding all 12 palette tokens with strict `#RRGGBB` validation and `DEFAULT_PALETTE` fallback on missing, non-string, or invalid values; never mutates `pal`.
- `render_compact_dossier(snapshot: ImageSnapshot, width: int = 60, pal: Mapping[str, str] | None = None, *, max_segments: int = DEFAULT_DOSSIER_MAX_SEGMENTS, max_ascii: int = DEFAULT_DOSSIER_MAX_ASCII, max_head_bytes: int = DEFAULT_DOSSIER_HEAD_BYTES, max_lines: int = MAX_DOSSIER_LINES) -> Text`
  - Builds the Option A compact Rich `Text` summary (never using Rich markup parsing, zero `Style.link`, zero `Style.meta`):
    - Header line(s): format (`S19`/`HEX`), record count, CRC status (`CRC OK` vs `CRC <n> ERR`), optional integrity/out-of-order notice counts, total bytes, and address span (`0x... - 0x...` or `empty image`).
    - Segments block: up to `max_segments` contiguous ranges with hex range, human size, width-bounded proportional occupancy bar, `!OVL` badge on segments with overlapping writes, and `+<n> more segments` overflow indicator.
    - Top ASCII block: up to `max_ascii` sanitized strings from `extract_top_ascii`, omitted when none exist.
    - Head sample block: up to `max_head_bytes` bytes in hex + printable ASCII preview, omitted on empty snapshots.
    - Width clamping: `effective_width = max(MIN_DOSSIER_WIDTH, int(width))` (guarding `bool`/non-int), every emitted line `<= effective_width` cells, total lines `<= max(1, min(MAX_DOSSIER_LINES, max_lines))`.
- `render_dossier_for_path(path: Path, width: int = 60, pal: Mapping[str, str] | None = None, *, max_file_bytes: int = MAX_DOSSIER_FILE_BYTES) -> Text | None`
  - Returns `None` for non-`Path`, embedded-NUL, or unsupported-extension inputs without raising.
  - Checks file size / regular-file safety and loads via `load_image_snapshot(path, max_bytes=max_file_bytes)`.
  - If file exceeds `max_file_bytes`, returns a compact sanitized Rich `Text` notice (`> 8 MiB Dossier cap — press I to inspect`).
  - On any other load error (missing, symlink, FIFO, unreadable, bad UTF-8), returns a compact sanitized error `Text` bounded to `effective_width` and `<= MAX_DOSSIER_LINES` without raising.

### `s19_app/folio_plugin/__init__.py`

- `class S19FolioPlugin`:
  - Class/instance attributes:
    - `api_version: int = 1`
    - `id: str = "s19"`
    - `label: str = "S19 Inspector"`
    - `extensions: tuple[str, ...] = PLUGIN_EXTENSIONS`
  - `matches(self, path: Path) -> bool`
    - Pure extension check (case-insensitive) without disk reads; returns strict `bool` (`False` on non-`Path`, embedded NUL, trailing separator, or unsupported extension; never raises).
  - `render_dossier(self, path: Path, width: int, pal: Mapping[str, str]) -> Text | None`
    - Delegates to `render_dossier_for_path(path, width, pal)` without mutating `pal` or importing `textual`/`folio`.
  - `open_screen(self, path: Path, pal: Mapping[str, str]) -> Any`
    - Returns `None` cleanly in `inc-2` (wired to `S19InspectorScreen` in `inc-3`); never raises on invalid inputs.
- `create_plugin() -> S19FolioPlugin`
  - Entry-point factory returning a fresh `S19FolioPlugin()` instance.

### `pyproject.toml`

```toml
[project.entry-points."folio.plugins"]
s19 = "s19_app.folio_plugin:create_plugin"
```

## Standing Law Constraints

- Never define `safe_text` or `_CONTROL_SCRUB` (`tests/test_import_census.py`); use `sanitize_query_label` from `s19_app.folio_plugin.query`.
- Never import `folio`, `textual`, or `s19_app.tui` inside `dossier.py` or `__init__.py` (`R-FPLG-045`).
- All `Text` objects built strictly via `Text.append(text, style=...)` (no markup parsing, no `Style.link`, no `Style.meta`).
