# S19 folio plugin inc-2 graph

## Nodes

resolve_palette
req: R-FPLG-032
in: Mapping[str,str]? pal = None
out: Mapping[str,str] resolved
func: returns a read-only MappingProxyType holding all twelve folio host palette keys (`ground`, `panel`, `elevated`, `ink`, `dim`, `accent`, `source`, `ready`, `warn`, `alert`, `track`, `selected`), validating each override as `#RRGGBB` and falling back to DEFAULT_PALETTE without mutating the caller mapping
module: s19_app/folio_plugin/dossier.py
examples: (T-12) `resolve_palette({"accent": "#112233", "warn": "bad"})` -> read-only mapping with `accent=="#112233"`, `warn==DEFAULT_PALETTE["warn"]`, and all 12 keys present

render_compact_dossier
req: R-FPLG-032, R-FPLG-033, R-FPLG-034, R-FPLG-035, R-FPLG-036, R-FPLG-037, R-FPLG-039
in: ImageSnapshot snapshot; int width = 60; Mapping[str,str]? pal = None; int max_segments = DEFAULT_DOSSIER_MAX_SEGMENTS; int max_ascii = DEFAULT_DOSSIER_MAX_ASCII; int max_head_bytes = DEFAULT_DOSSIER_HEAD_BYTES; int max_lines = MAX_DOSSIER_LINES
out: Text renderable
func: renders Option A compact Rich Text summary with format, record count, CRC status, integrity/out-of-order counts, byte size and address span, bounded segment occupancy bars with `!OVL` overlap markers and overflow counter, sanitized top ASCII strings via `extract_top_ascii`, and head byte sample; clamps width >= 20 and lines <= 40 with every line within width, handles zero-byte snapshots without division by zero, and emits zero Style.link or Style.meta
module: s19_app/folio_plugin/dossier.py
examples: (T-13) loaded S19 snapshot with overlap and ASCII string at `width=44` -> Rich `Text` <= 40 lines, every line <= 44 chars, containing `S19`, `CRC`, `!OVL`, top ASCII, and head hex bytes

render_dossier_for_path
req: R-FPLG-032, R-FPLG-036, R-FPLG-038, R-FPLG-039, R-FPLG-043
in: Path path; int width = 60; Mapping[str,str]? pal = None; int max_file_bytes = MAX_DOSSIER_FILE_BYTES
out: Text? renderable
func: returns None for non-Path, embedded-NUL, or unsupported-extension inputs; enforces `max_file_bytes` (8 MiB fast-triage cap) via `load_image_snapshot`, returning a compact sanitized notice Text on oversize or load errors (never raising) and delegating successful loads to `render_compact_dossier`
module: s19_app/folio_plugin/dossier.py
examples: (T-14) unsupported `foo.bin` -> `None`; oversized `.s19` -> compact sanitized Rich `Text` mentioning preview cap and `I`; valid `.s19` -> Option A compact Dossier `Text`

S19FolioPlugin.matches
req: R-FPLG-040, R-FPLG-041, R-FPLG-042, R-FPLG-045
in: S19FolioPlugin self; Path path
out: bool matched
func: validates `isinstance(path, Path)` with no NUL byte and checks case-insensitive suffix against `SUPPORTED_IMAGE_EXTENSIONS` without reading file contents, returning strict `bool` True or False without raising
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
func: returns None cleanly in increment 2 without raising on any path or palette input (placeholder hook wired to S19InspectorScreen in increment 3)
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
render_dossier_for_path ──▶ load_image_snapshot
render_dossier_for_path ──▶ render_compact_dossier
render_dossier_for_path ──▶ resolve_palette
render_dossier_for_path ──▶ sanitize_query_label
S19FolioPlugin.render_dossier ──▶ render_dossier_for_path
create_plugin ──▶ S19FolioPlugin.matches
