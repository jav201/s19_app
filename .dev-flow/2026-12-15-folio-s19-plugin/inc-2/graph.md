# S19 folio plugin inc-2 graph

## Nodes

is_supported_image_path
req: R-FPLG-041, R-FPLG-042, R-FPLG-043
in: object path
out: bool matched
func: performs pure lexical check with zero filesystem I/O, verifying `isinstance(path, Path)`, absence of NUL bytes in `os.fspath(path)`, and case-insensitive suffix membership in `SUPPORTED_IMAGE_EXTENSIONS`, catching any hostile Path subclass exception and returning strict bool
module: s19_app/folio_plugin/dossier.py
examples: (T-11b) `is_supported_image_path(Path("ecu.S19"))` -> `True`; `is_supported_image_path(Path("bad\x00.s19"))` -> `False`; `is_supported_image_path("ecu.s19")` -> `False`

resolve_palette
req: R-FPLG-032
in: Mapping[str,str]? pal = None
out: Mapping[str,str] resolved
func: accepts any Mapping or non-mapping input without mutation, iterates strictly over the 12 canonical `PALETTE_KEYS`, validates each override as exact `#RRGGBB` (no trailing newline) normalized uppercase or falls back to `DEFAULT_PALETTE`, and returns a read-only MappingProxyType
module: s19_app/folio_plugin/dossier.py
examples: (T-12) `resolve_palette({"accent": "#1122aa", "warn": "#112233\n"})` -> read-only mapping with `accent=="#1122AA"`, `warn==DEFAULT_PALETTE["warn"]`, and all 12 keys present

render_compact_dossier
req: R-FPLG-032, R-FPLG-033, R-FPLG-034, R-FPLG-035, R-FPLG-036, R-FPLG-037, R-FPLG-039
in: ImageSnapshot snapshot; int width = 60; Mapping[str,str]? pal = None; int max_segments = DEFAULT_DOSSIER_MAX_SEGMENTS; int max_ascii = DEFAULT_DOSSIER_MAX_ASCII; int max_head_bytes = DEFAULT_DOSSIER_HEAD_BYTES; int max_lines = MAX_DOSSIER_LINES
out: Text renderable
func: validates exact-int knobs rejecting bools and negatives, renders Option A compact Rich `Text(no_wrap=True)` using resolved host palette `Style(color=...)` only (zero Style.link/Style.meta, <= 256 segments/line, every line clipped to display `cell_len <= effective_width`, <= 40 lines); displays format, record count, truthful CRC/parse/integrity/out-of-order counts (never false `CRC OK` on zero-record error files), up to 2 sanitized error samples, byte count and span (or empty-image notice), finite-guarded segment bars folding at narrow widths so `!OVL` is never clipped, sanitized top ASCII strings, and width-responsive Head Sample hex + ASCII rows
module: s19_app/folio_plugin/dossier.py
examples: (T-13) loaded S19 snapshot with overlap and ASCII string at `width=24` -> Rich `Text(no_wrap=True)` <= 40 lines, every line `cell_len <= 24`, preserving `!OVL`, top ASCII, and Head Sample hex + ASCII

render_dossier_for_path
req: R-FPLG-032, R-FPLG-036, R-FPLG-038, R-FPLG-039, R-FPLG-043
in: Path path; int width = 60; Mapping[str,str]? pal = None; int max_file_bytes = MAX_DOSSIER_FILE_BYTES
out: Text? renderable
func: returns None when `not is_supported_image_path(path)`; clamps exact-int `max_file_bytes >= 0` and delegates solely to a single `load_image_snapshot(path, max_bytes=effective_max_bytes)` call (zero pre-stat); detects oversize strictly via `"File exceeds size limit ("` prefix rendering a sanitized active-cap notice mentioning `I`, renders sanitized error notice on any load failure without raising, and delegates valid snapshots to `render_compact_dossier`
module: s19_app/folio_plugin/dossier.py
examples: (T-14) unsupported `foo.bin` or NUL path -> `None`; oversized `.s19` -> compact sanitized Rich `Text` showing active cap and `I`; valid `.s19` -> Option A compact Dossier `Text`

S19FolioPlugin.matches
req: R-FPLG-040, R-FPLG-041, R-FPLG-042, R-FPLG-045
in: S19FolioPlugin self; Path path
out: bool matched
func: delegates to pure lexical `is_supported_image_path(path)` with zero filesystem I/O, returning strict `bool` True or False without raising
module: s19_app/folio_plugin/__init__.py
examples: (T-15) `S19FolioPlugin().matches(Path("ecu.S19"))` -> `True`; `matches("ecu.s19")` or `matches(Path("bad\x00.s19"))` -> `False`

S19FolioPlugin.render_dossier
req: R-FPLG-040, R-FPLG-043, R-FPLG-045
in: S19FolioPlugin self; Path path; int width; Mapping[str,str] pal
out: Text? renderable
func: delegates Dossier preview rendering to `render_dossier_for_path(path, width, pal)` without mutating `pal` or importing `folio`, `textual`, or `s19_app.tui`
module: s19_app/folio_plugin/__init__.py
examples: (T-16) `S19FolioPlugin().render_dossier(Path("fw.s19"), 48, {"accent": "#FF8A3D"})` -> compact Rich `Text` leaving `pal` unchanged

S19FolioPlugin.open_screen
req: R-FPLG-040, R-FPLG-044, R-FPLG-045
in: S19FolioPlugin self; Path path; Mapping[str,str] pal
out: object? screen
func: returns None cleanly in increment 2 without raising on any path or palette input (placeholder hook wired lazily to S19InspectorScreen in increment 3)
module: s19_app/folio_plugin/__init__.py
examples: (T-17) `S19FolioPlugin().open_screen(Path("fw.s19"), {})` -> `None`

create_plugin
req: R-FPLG-044, R-FPLG-045
in: none
out: S19FolioPlugin plugin
func: entry-point factory registered under `[project.entry-points."folio.plugins"]` as `s19 = "s19_app.folio_plugin:create_plugin"` returning a fresh `S19FolioPlugin` instance without importing `folio` or `textual`
module: s19_app/folio_plugin/__init__.py
examples: (T-18) `create_plugin()` -> `S19FolioPlugin` with `api_version == 1`, `id == "s19"`, `label == "S19 Inspector"`

## Edges

render_compact_dossier ──▶ resolve_palette
render_compact_dossier ──▶ extract_top_ascii
render_compact_dossier ──▶ sanitize_query_label
render_dossier_for_path ──▶ is_supported_image_path
render_dossier_for_path ──▶ load_image_snapshot
render_dossier_for_path ──▶ render_compact_dossier
render_dossier_for_path ──▶ resolve_palette
render_dossier_for_path ──▶ sanitize_query_label
S19FolioPlugin.matches ──▶ is_supported_image_path
S19FolioPlugin.render_dossier ──▶ render_dossier_for_path
create_plugin ──▶ S19FolioPlugin.matches
create_plugin ──▶ S19FolioPlugin.render_dossier
create_plugin ──▶ S19FolioPlugin.open_screen
