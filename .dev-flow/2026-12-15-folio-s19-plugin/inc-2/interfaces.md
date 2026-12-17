# Shared interfaces — folio-s19-plugin inc-2

Pinned contracts owned by `inc-2`, consuming `inc-1` (`s19_app.folio_plugin.engine` and `s19_app.folio_plugin.query`) read-only and consumed by `inc-3` (`screen.py`, `widgets.py`). Zero imports of `folio`, `textual`, or `s19_app.tui`. All public functions/methods follow `PROJECT_RULES.md` docstrings (`Summary -> Args -> Returns -> Raises -> Data Flow -> Dependencies -> Example`) and Python 3.11+ typing (`from __future__ import annotations`).

## File Ownership (E4)

- **Group A (`dossier_plugin`)**: `s19_app/folio_plugin/dossier.py`, `s19_app/folio_plugin/__init__.py`, `pyproject.toml` (3 source files, `<= 4` budget).

## Constants

### `s19_app/folio_plugin/dossier.py`

```python
MIN_DOSSIER_WIDTH: int = 20
MAX_DOSSIER_LINES: int = 40
MAX_DOSSIER_SEGMENTS_PER_LINE: int = 256
MAX_DOSSIER_FILE_BYTES: int = 8388608       # 8 MiB fast-triage cap
DEFAULT_DOSSIER_MAX_SEGMENTS: int = 6
DEFAULT_DOSSIER_MAX_ASCII: int = 4
DEFAULT_DOSSIER_HEAD_BYTES: int = 16
MAX_DOSSIER_ERROR_SAMPLES: int = 2

PALETTE_KEYS: tuple[str, ...] = (
    "ground", "panel", "elevated", "ink", "dim", "accent",
    "source", "ready", "warn", "alert", "track", "selected",
)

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

- `is_supported_image_path(path: object) -> bool`
  - Pure lexical check with zero filesystem I/O (no `stat`, `lstat`, `is_dir`, or `open`).
  - Returns strict `bool` `True` only when `isinstance(path, Path)` (rejecting `PurePath`, `str`, `None`, etc.), `os.fspath(path)` contains no NUL byte (`"\x00"`), and `path.suffix.lower() in SUPPORTED_IMAGE_EXTENSIONS`; catches any exception from hostile `Path` subclasses and returns `False`.
- `resolve_palette(pal: Mapping[str, str] | None = None) -> Mapping[str, str]`
  - Accepts any `Mapping` (including read-only `MappingProxyType`) or non-mapping input without mutating it.
  - Iterates strictly over the 12 canonical `PALETTE_KEYS` (`O(12)`, dropping unknown keys); validates each override with exact `isinstance(v, str)` (and `str.__str__`) matching `\A#[0-9A-Fa-f]{6}\Z`, normalizing to uppercase `#RRGGBB`, or falls back to `DEFAULT_PALETTE[key]`. Returns read-only `MappingProxyType`.
- `render_compact_dossier(snapshot: ImageSnapshot, width: int = 60, pal: Mapping[str, str] | None = None, *, max_segments: int = DEFAULT_DOSSIER_MAX_SEGMENTS, max_ascii: int = DEFAULT_DOSSIER_MAX_ASCII, max_head_bytes: int = DEFAULT_DOSSIER_HEAD_BYTES, max_lines: int = MAX_DOSSIER_LINES) -> Text`
  - Strict `type(x) is int` validation on every numeric knob (rejecting `bool` and non-ints):
    - `effective_width = max(MIN_DOSSIER_WIDTH, width)` if `type(width) is int` else `MIN_DOSSIER_WIDTH` (never right-pads lines to `effective_width`).
    - `effective_max_lines = max(1, min(MAX_DOSSIER_LINES, max_lines))` if `type(max_lines) is int` else `MAX_DOSSIER_LINES`.
    - `effective_max_segments = max(0, min(MAX_DOSSIER_LINES, max_segments))` if `type(max_segments) is int` else `DEFAULT_DOSSIER_MAX_SEGMENTS`.
    - `effective_max_ascii = max(0, min(MAX_DOSSIER_LINES, max_ascii))` if `type(max_ascii) is int` else `DEFAULT_DOSSIER_MAX_ASCII`.
    - `effective_max_head = max(0, min(64, max_head_bytes))` if `type(max_head_bytes) is int` else `DEFAULT_DOSSIER_HEAD_BYTES`.
  - Builds Option A compact Rich `Text(no_wrap=True)` styled exclusively via `Style(color=resolved[key])` (zero markup parsing, zero hardcoded colors, zero `Style.link`, zero `Style.meta`, `<= MAX_DOSSIER_SEGMENTS_PER_LINE` Rich segments per line, every line clipped to `rich.cells.cell_len(line) <= effective_width`, total lines `<= effective_max_lines`):
    - Header & error summary: format (`S19`/`HEX`), record count, CRC status (`CRC OK` styled `ready` ONLY when `error_count == 0 and record_count > 0`; `CRC N/A` when `record_count == 0 and error_count > 0`; `CRC <n> ERR` in `alert` when `checksum_error_count > 0`; `CRC OK` in `warn`/`dim` alongside non-CRC error counts when `checksum_error_count == 0 and error_count > 0`), explicit `other_errors = max(0, error_count - checksum_error_count - integrity_notice_count)` in `alert`, `integrity_notice_count` in `warn`, `out_of_order_count` in `warn`, total bytes, address span (or `empty image`), plus up to `MAX_DOSSIER_ERROR_SAMPLES` (2) sanitized `snapshot.error_samples` lines whenever non-empty.
    - Segments block (omitted when `effective_max_segments == 0` or empty): guards non-finite `occupancy_ratio` (`0.0` if not finite, clamped `0.0..1.0`); renders address range, human size, width-bounded bar (`0..16` cells), `!OVL` overlap cue (folding to 2 compact lines at narrow widths `20..43` so `!OVL` is NEVER clipped away), and `+<k> more segments` overflow indicator.
    - Top ASCII block (omitted when `effective_max_ascii == 0` or none found): up to `effective_max_ascii` sanitized strings via `extract_top_ascii`.
    - Head sample block (omitted when `effective_max_head == 0` or empty): width-responsive `bytes_per_row` (`4` at `20..33`, `8` at `34..63`, up to `16` at wide widths) keeping both hex bytes and printable ASCII preview visible at every width `>= 20`.
- `render_dossier_for_path(path: Path, width: int = 60, pal: Mapping[str, str] | None = None, *, max_file_bytes: int = MAX_DOSSIER_FILE_BYTES) -> Text | None`
  - Returns `None` immediately when `not is_supported_image_path(path)`.
  - Clamps `effective_max_bytes = max_file_bytes` if `type(max_file_bytes) is int and max_file_bytes >= 0` else `MAX_DOSSIER_FILE_BYTES`.
  - Performs ZERO direct `stat`/`lstat`/`open` calls — delegates strictly to a single `load_image_snapshot(path, max_bytes=effective_max_bytes)` call.
  - Detects oversize strictly via `res.error.startswith("File exceeds size limit (")` (unspoofable by symlinks) and renders a compact sanitized `Text(no_wrap=True)` notice referencing the active human-readable cap (`8 MiB` for default) and `press I to inspect`.
  - On any other load error (missing, symlink, FIFO, bad UTF-8, unreadable), renders a compact sanitized error `Text(no_wrap=True)` bounded to `effective_width` cells and `<= MAX_DOSSIER_LINES` without raising.

### `s19_app/folio_plugin/__init__.py`

- `class S19FolioPlugin`:
  - `api_version: int = 1`
  - `id: str = "s19"`
  - `label: str = "S19 Inspector"`
  - `extensions: tuple[str, ...] = PLUGIN_EXTENSIONS`
  - `matches(self, path: Path) -> bool`: delegates to `is_supported_image_path(path)`.
  - `render_dossier(self, path: Path, width: int, pal: Mapping[str, str]) -> Text | None`: delegates to `render_dossier_for_path(path, width, pal)` without mutating `pal`.
  - `open_screen(self, path: Path, pal: Mapping[str, str]) -> Any`: returns `None` cleanly in `inc-2` without raising on any input (wired lazily to `S19InspectorScreen` in `inc-3`).
- `create_plugin() -> S19FolioPlugin`: returns a fresh `S19FolioPlugin()` instance.

### `pyproject.toml`

```toml
[project.entry-points."folio.plugins"]
s19 = "s19_app.folio_plugin:create_plugin"
```

## Standing Law Constraints

- Never define `safe_text` or `_CONTROL_SCRUB` and never import `s19_app.utils.safe_text` or `s19_app.render.format` (`microbar`) in `s19_app/folio_plugin/` (`tests/test_import_census.py` `TC-653`/`TC-654` exact-set guards).
- Never import `folio`, `textual`, or `s19_app.tui` inside `dossier.py` or `__init__.py` (`R-FPLG-045`).
- All `Text` objects built strictly with `Text(no_wrap=True)` and `Text.append(text, style=Style(color=...))` (no markup parsing, no `Style.link`, no `Style.meta`, `<= 256` segments per line).
- For `R-FPLG-044` tests, verify both `pyproject.toml` via `tomllib` and built wheel metadata (`setuptools.build_meta.prepare_metadata_for_build_wheel`) without mutating global site-packages.
