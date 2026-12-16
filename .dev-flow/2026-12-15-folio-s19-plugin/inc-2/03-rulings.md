# Rulings, increment 2

Independent E3 design and security review of `s19_app` batch `.dev-flow/2026-12-15-folio-s19-plugin`, increment `inc-2`. All 6 findings ruled `fixed` by the conductor and resolved in `01-requirements.md`, `interfaces.md`, and `graph.md` before E4 implementation.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `01-requirements.md` `R-FPLG-033`, `R-FPLG-037`, `R-FPLG-039`; `interfaces.md` `render_compact_dossier`; `graph.md` `render_compact_dossier` |
| F-2 | E3 | MAJOR | fixed | `01-requirements.md` `R-FPLG-034`, `R-FPLG-035`, `R-FPLG-036`; `interfaces.md` `render_compact_dossier`; `graph.md` `render_compact_dossier` |
| F-3 | E3 | MAJOR | fixed | `01-requirements.md` `R-FPLG-032`, `R-FPLG-036`, `R-FPLG-038`; `interfaces.md` `resolve_palette`, `render_compact_dossier`, `render_dossier_for_path`; `graph.md` |
| F-4 | E3 | MAJOR | fixed | `01-requirements.md` `R-FPLG-038`; `interfaces.md` `render_dossier_for_path`; `graph.md` `render_dossier_for_path` |
| F-5 | E3 | MAJOR | fixed | `01-requirements.md` `R-FPLG-041`, `R-FPLG-042`, `R-FPLG-043`; `interfaces.md` `S19FolioPlugin.matches`, `render_dossier_for_path`; `graph.md` `S19FolioPlugin.matches`, `render_dossier_for_path` |
| F-6 | E3 | MINOR | fixed | `interfaces.md` Constants, Public API Signatures, Standing Law Constraints; `graph.md` Edges |
| F-7 | E5 | MAJOR | fixed | `tests/test_folio_plugin_dossier.py` (`R-FPLG-034/1`, `036/1`, `036/2`, `036/5`, `039/1`) |
| F-8 | E5 | MINOR | fixed | `s19_app/folio_plugin/dossier.py` `_append_head_sample_rows` |
| F-9 | E5 | MINOR | fixed | `s19_app/folio_plugin/dossier.py` `is_supported_image_path`, `resolve_palette`, `render_dossier_for_path` |
| F-10 | E5 | MINOR | fixed | `tests/test_folio_plugin_dossier.py` scoped `monkeypatch.context()` I/O traps |
| F-11 | E5 | MINOR | deferred | `s19_app/folio_plugin/dossier.py` private helper docstring polish |

## E3 findings

### F-1 (BLOCKER, design-gap) -- False CRC OK on non-CRC parse/validation errors and omitted error samples

- **Evidence:** Probed `s19_app.folio_plugin.engine.load_image_snapshot` on real malformed files:
  - S19 with 2 valid records + 2 garbled lines (`SRecord constructor` failures): `record_count=2, valid_record_count=2, checksum_error_count=0, integrity_notice_count=0, error_count=2, error_samples=('L2: Invalid S-record format: ...', ...)`.
  - HEX with 2 valid records + 1 bad line (`segment='prefix'`): `record_count=2, checksum_error_count=0, integrity_notice_count=0, error_count=1`.
  - Garbage-only S19 (2 unparseable lines, 0 records): `record_count=0, byte_count=0, checksum_error_count=0, integrity_notice_count=1, error_count=3`.
  - Truncated S19 (missing S9 terminator): `record_count=1, checksum_error_count=0, integrity_notice_count=1, error_count=1`.
- **Defect:** `interfaces.md` (`render_compact_dossier`) and `R-FPLG-033` only show `CRC OK` vs `CRC <n> ERR` plus optional integrity and out-of-order counts. Non-CRC parse and validation errors (`other_errors = max(0, error_count - checksum_error_count - integrity_notice_count)`) are completely invisible, causing corrupt S19/HEX files and 0-record garbage files to display a clean `CRC OK` triage status. Simultaneously, `R-FPLG-039` requires sanitizing error samples displayed in a compact Dossier, yet neither `R-FPLG-033` nor `interfaces.md` renders `snapshot.error_samples`.
- **Required fix:** Update `R-FPLG-033`, `R-FPLG-037`, `interfaces.md`, and `graph.md`:
  - Never print `CRC OK` when `record_count == 0 and error_count > 0` (render e.g. `CRC N/A` and error count in `alert`).
  - Surface `other_errors = max(0, error_count - checksum_error_count - integrity_notice_count)` in `alert` whenever non-zero, alongside `checksum_error_count` (`alert`), `integrity_notice_count` (`warn`), and `out_of_order_count` (`warn`).
  - Style `CRC OK` in `ready` only when `error_count == 0` and `record_count > 0`; when `checksum_error_count == 0` but `error_count > 0`, style with `warn`/`dim` alongside the explicit parse/integrity counts so corrupt or truncated images never show a false green badge.
  - Render up to 1-2 sanitized `snapshot.error_samples` lines (passed through `sanitize_query_label`, cell-clipped to `effective_width`, within `line_cap`) whenever `snapshot.error_samples` is non-empty, making `R-FPLG-039` non-vacuous on `render_compact_dossier`.

### F-2 (MAJOR, design-gap) -- Narrow width (20..40) clips !OVL and Head ASCII, cell-width vs char-width wrapping, occupancy_ratio NaN, and host 256-segment cap

- **Evidence:**
  - Arithmetic check: a 32-bit MCU segment (`0x08000000-0x0800FFFF`, 21 cells) + human size (5-8 cells) + occupancy bar (8 cells) + `!OVL` (4 cells) + spaces totals 41-44 cells, exceeding BOTH `MIN_DOSSIER_WIDTH = 20` and `folio`'s default Dossier width of 40 (`folio/src/folio/app.py` `_dossier_plugin_width`). A 16-byte single-line Head Sample (65+ cells) clips off its entire ASCII preview at width 40 and width 20.
  - Runtime check against `folio.plugins.safe_render_dossier`: a 16-character wide-CJK string has `cell_len == 28`; without `Text(no_wrap=True)` and cell-aware clipping (`rich.cells.cell_len`), `folio`'s `Console(width=20).render()` soft-wraps it into 2 lines and can push content past `MAX_DOSSIER_LINES = 40`.
  - `folio.plugins._materialize_rich_dossier` truncates output beyond `line_cap * MAX_DOSSIER_SEGMENTS_PER_LINE (256)` segments, and `folio`'s `ledger` theme is a light theme (`ground="#EAE2D0"`, `ink="#1C1A15"`).
- **Defect:** `graph.md` measures `<= 44 chars` instead of display cells; `R-FPLG-034`, `R-FPLG-035`, `R-FPLG-036`, and `interfaces.md` do not specify cell-width clipping, `Text(no_wrap=True)`, narrow-width responsive layout for segments and Head Sample, `occupancy_ratio` finite/range clamping (`NaN`/`inf` crashes `round()`), segment-count bounds (`<= 256` per line), or exclusive use of resolved host `#RRGGBB` palette tokens (no hardcoded dark-only colors or `_hex_byte_style`).
- **Required fix:** Update `R-FPLG-034`, `R-FPLG-035`, `R-FPLG-036`, `interfaces.md`, and `graph.md`:
  - Pin terminal display-cell clipping (`rich.cells.cell_len(line) <= effective_width`) and `Text(no_wrap=True)` on every emitted `Text` renderable, `<= 256` Rich segments per line, and styling exclusively via `rich.style.Style(color=...)` using validated `#RRGGBB` tokens from `resolve_palette(pal)`.
  - Pin `occupancy_ratio` clamping (`0.0` if non-finite, else clamped to `0.0..1.0`) and bar width clamping (`>= 0`, upper-capped at e.g. 16 cells). At narrow widths where one segment line exceeds `effective_width`, fold cleanly (e.g. 2 compact lines: range on line 1; size, bar, and `!OVL` on line 2) so `!OVL` is never clipped off at width 20..40.
  - Size Head Sample `bytes_per_row` dynamically to `effective_width` (e.g. 4 bytes/row at width 20, 8 at width 40, up to 16 at wide widths), masking byte values to `0..255` and emitting printable `0x20..0x7E` or `.` so both hex bytes and ASCII preview remain visible at every width `>= 20`.

### F-3 (MAJOR, design-gap) -- Unchecked bool/negative/non-int knobs and resolve_palette edge cases (non-Mapping, trailing newline, case policy)

- **Evidence:**
  - In Python, `isinstance(True, int)` is `True` (`int(True) == 1`). Passing negative `max_segments=-2` or `max_head_bytes=-4` into Python slicing (`segments[:max_segments]`, `head_sample[:max_head_bytes]`) returns `len - 2` / `len - 4` items instead of 0.
  - Probed `load_image_snapshot(path, max_bytes="bad")` -> raised `TypeError: '<' not supported between instances of 'str' and 'int'`; `max_bytes=True` silently enforces a 1-byte limit.
  - Probed `re.compile(r"^#[0-9A-Fa-f]{6}$").match("#112233\n")` -> returned `True` (trailing newline passes `$`), whereas `re.compile(r"\A#[0-9A-Fa-f]{6}\Z").fullmatch("#112233\n")` returned `False`.
- **Defect:** `interfaces.md`, `R-FPLG-032`, `R-FPLG-036`, and `R-FPLG-038` leave `max_segments`, `max_ascii`, `max_head_bytes`, `max_lines`, `max_file_bytes`, non-`Mapping` `pal` (`None`, `42`, `"red"`, raising `.get()`), `\A...\Z` anchoring, `str` subclass coercion, unknown-key handling, and uppercase/lowercase `#rrggbb` case policy under-specified.
- **Required fix:** Update `R-FPLG-032`, `R-FPLG-036`, `R-FPLG-038`, `interfaces.md`, and `graph.md`:
  - Use strict `type(x) is int` (rejecting `bool` and non-ints) for all numeric parameters: `width` -> `max(MIN_DOSSIER_WIDTH, width)` else `MIN_DOSSIER_WIDTH` (matching `folio.plugins.safe_render_dossier`), never right-padding lines to `width`; `max_lines` -> `max(1, min(MAX_DOSSIER_LINES, max_lines))` else `MAX_DOSSIER_LINES`; `max_segments` / `max_ascii` / `max_head_bytes` -> clamped to `0..MAX_DOSSIER_LINES` (and `0..64` for `max_head_bytes`) else `DEFAULT_*`, omitting the section cleanly when 0; `max_file_bytes` -> `max_file_bytes` when `type(x) is int and x >= 0` else `MAX_DOSSIER_FILE_BYTES`.
  - In `resolve_palette(pal)`: accept any `Mapping` (including `MappingProxyType`) without mutation; if not `isinstance(pal, Mapping)` or `.get()` raises, fall back cleanly to `DEFAULT_PALETTE`; iterate strictly over the 12 canonical keys (`O(12)`, dropping unknown keys); validate exact `isinstance(v, str)` (coerced via `str.__str__`) against `\A#[0-9A-Fa-f]{6}\Z` (rejecting `#FFF`, `#GGGGGG`, `#123456\n`, named colors, whitespace, and Rich style strings), and explicitly pin lowercase/uppercase handling (accept both cases, e.g. normalize `.upper()` or preserve exact validated string).

### F-4 (MAJOR, design-gap) -- TOCTOU / symlink pre-stat hazard, spoofable oversize detection, and hardcoded 8 MiB notice

- **Evidence:**
  - `interfaces.md` (`render_dossier_for_path`) states "Checks file size / regular-file safety and loads via `load_image_snapshot(path, max_bytes=max_file_bytes)`" and hardcodes the notice string `> 8 MiB Dossier cap -- press I to inspect`.
  - Direct inspection of `s19_app/folio_plugin/engine.py` confirms `load_image_snapshot` already executes `lstat` -> `S_ISLNK`/`S_ISREG` -> `st_size > max_bytes` -> `open(O_RDONLY | O_NONBLOCK | O_NOFOLLOW)` -> `fstat` -> `S_ISREG`/inode/size checks, returning `"File exceeds size limit (<size> > <max_bytes> bytes)"` ONLY for verified regular non-symlink files.
  - Probed `load_image_snapshot` on a symlink to an oversize file -> `"Refused symlink: link_big.s19"`, FIFO -> `"Not a regular file: pipe.s19"`, oversize regular file -> `"File exceeds size limit (2200 > 100 bytes)"`.
- **Defect:** Adding a separate `stat`/`lstat` pre-check in `dossier.py` introduces a TOCTOU window and risks symlink traversal (`path.stat()` follows symlinks to large files). Furthermore, detecting oversize via substring match (`"exceeds size limit" in err`) can be spoofed by a symlink named `File exceeds size limit (9 > 1 bytes).s19` (whose error is `"Refused symlink: File exceeds size limit (9 > 1 bytes).s19"`). Finally, hardcoding `8 MiB` is incorrect when a caller passes a custom `max_file_bytes`.
- **Required fix:** Update `R-FPLG-038`, `interfaces.md`, and `graph.md`:
  - Prohibit direct `stat`/`lstat`/`open` in `dossier.py`; rely solely on the single `load_image_snapshot(path, max_bytes=effective_max_bytes)` call.
  - Detect oversize strictly via `res.error.startswith("File exceeds size limit (")` (unspoofable across all 19 error branches in `engine.py`).
  - Format the oversize notice using the active `effective_max_bytes` human-readable size (`8 MiB` for default `8388608`).

### F-5 (MAJOR, design-gap) -- Unsatisfiable trailing-separator claim in matches(), blocking-I/O ambiguity in R-FPLG-041, and NUL-path drift in R-FPLG-043

- **Evidence:**
  - Probed Python `pathlib.Path`: `Path("dir.s19/")` strips the trailing separator at construction time (`str == 'dir.s19'`, `suffix == '.s19'`); `Path("bad\x00.s19")` has `suffix == '.s19'`; `isinstance(PurePosixPath("a.s19"), Path)` is `False`.
  - Verified `folio/src/folio/app.py` (`_probe_local_regular_file`) already rejects directories, symlinks, remote network paths, and non-regular files before calling `matches()`, and `load_image_snapshot` enforces `O_NOFOLLOW` + `S_ISREG` inside `render_dossier_for_path`.
- **Defect:** `interfaces.md` (`S19FolioPlugin.matches`) claims `False on ... trailing separator`, which is impossible for `Path("dir.s19/")` without performing filesystem `stat`/`is_dir` I/O (contradicting `R-FPLG-041` non-blocking matching). Meanwhile, `R-FPLG-043` omits embedded-NUL paths (which have `.suffix == '.s19'`) even though `interfaces.md` and `graph.md` require `render_dossier_for_path` to return `None` on embedded-NUL paths.
- **Required fix:** Update `R-FPLG-041`, `R-FPLG-042`, `R-FPLG-043`, `interfaces.md`, and `graph.md`:
  - Remove the unsatisfiable `Path("dir.s19/")` trailing-separator promise from `interfaces.md` (note that `Path` normalizes trailing slashes at construction; lexical guards only see a trailing separator on custom `Path` subclasses whose `os.fspath` retains one).
  - Clarify `R-FPLG-041` to forbid any filesystem I/O (pure lexical `Path` inspection: no `stat`, `lstat`, `is_dir`, or `open` calls).
  - Align `R-FPLG-043` explicitly with `R-FPLG-042` (return `None` for non-`Path` including `PurePath`, embedded-NUL, empty suffix, or unsupported extension, catching any exception from hostile `Path` subclasses).

### F-6 (MINOR, design-gap) -- Missing render.format/safe_text import-census guards, inc-3 helper exports, graph edges, and editable metadata note

- **Evidence:**
  - Inspected `tests/test_import_census.py`: `test_tc653_safe_text_import_census` enforces set-equality on `s19_app.utils.safe_text` importers (`MEASURED_SAFE_TEXT_CONSUMERS`), and `test_tc654_format_census_and_shim_identity` enforces set-equality on `s19_app.render.format` importers (`MEASURED_FORMAT_CONSUMERS`, which owns `microbar`).
  - Inspected `s19tool-1.0.0.dist-info`: `entry_points.txt` currently lists only `s19tui` and will not reflect `[project.entry-points."folio.plugins"]` until editable metadata is refreshed.
- **Defect:** `interfaces.md` Standing Law Constraints only warns against defining `safe_text`/`_CONTROL_SCRUB`, omitting the import-set prohibitions on `s19_app.utils.safe_text` and `s19_app.render.format` (`microbar`). In addition, `inc-3` (`S19InspectorScreen`, `S19FolioPlugin.open_screen`) benefits from exporting `PALETTE_KEYS: tuple[str, ...]` and a shared lexical `is_supported_image_path(path: object) -> bool` helper (preventing path-gating drift across `matches`, `render_dossier_for_path`, and `inc-3`'s lazy `open_screen` before importing `textual`), and `graph.md` only links `create_plugin` to `S19FolioPlugin.matches`.
- **Required fix:** Update `interfaces.md` Standing Law Constraints and Public API Signatures (export `PALETTE_KEYS` and `is_supported_image_path`; note never to import `s19_app.utils.safe_text` or `s19_app.render.format`; note E4 `R-FPLG-044` verification should check both `pyproject.toml` via `tomllib` and built/refreshed distribution metadata) and tighten `graph.md` edges.

## Verified safety claims (with proof)

- **Host v1 plugin validation parity:** Probed `folio.plugins.validate_plugin_object` against a mock matching `S19FolioPlugin` (`api_version=1`, `id="s19"`, `label="S19 Inspector"`, `extensions=(".hex", ".ihex", ".mot", ".s19", ".s28", ".s37", ".srec")`, callable `matches`/`render_dossier`/`open_screen`) -> `loaded is not None`, `diag is None`, normalized extensions identical.
- **Palette token parity across all folio themes:** Probed `folio.themes.PALETTES` (`corgi`, `darkside`, `ledger`) -> all 3 themes expose the exact same 12 keys listed in `interfaces.md`; `corgi` hex values match `DEFAULT_PALETTE` 12/12; `folio.plugins.safe_render_dossier` passes `MappingProxyType` and accepts `Style(color=pal[k], bold=True)` with `link=None`, `meta={}`, `error=None`.
- **Forbidden import isolation (`R-FPLG-045`):** Probed importing `s19_app.folio_plugin.query`, `s19_app.folio_plugin.engine`, `rich.cells`, `rich.style`, `rich.text` in the project Python 3.11 environment -> zero `folio`, `textual`, or `s19_app.tui` entries in `sys.modules`.
- **Sanitization coverage (`R-FPLG-039`):** Probed `sanitize_query_label` against 7/8-bit OSC (BEL and ST), DCS, 7/8-bit CSI, lone ESC, Unicode bidi overrides/isolates/marks (`U+061C`, `U+200E-200F`, `U+202A-202E`, `U+2066-2069`), C0/C1 controls, and CR/LF/U+0085/U+2028/U+2029 -> all stripped cleanly.
- **Standing repo guards for `pyproject.toml` and frozen engine:** Directly inspected `tests/test_engine_unchanged.py` (`_ENGINE_PATHS` excludes `folio_plugin/` and `pyproject.toml`), `tests/test_b101_doc_hygiene.py` (only checks `project.scripts`, `project.dependencies`, `tool.pytest.ini_options.markers`, not `project.entry-points`), and `tests/test_tui_directionb.py` (`test_tc028_processing_libs_absent_from_pyproject` only forbids `bincopy`/`pya2l`/`crcmod`).

## Checks not run at E3 (and why)

- **Test case `full`/`partial` mark audit:** No `inc-2` test cases (`02-test-cases.md` or test modules) exist yet at E3.
- **Implementation execution, `pytest`, `compileall`, negative-control mutant runs, and live `folio` integration tests:** No `inc-2` product code (`dossier.py`, `S19FolioPlugin`, `create_plugin`, `pyproject.toml` entry point) exists yet at E3.
- **Editable wheel / metadata build (`setuptools.build_meta.prepare_metadata_for_build_wheel`) with the new entry point:** Not run because `pyproject.toml` is read-only at E3; defer to E4/E5 validation.
- **Windows UNC / reparse-point runtime behavior:** Linux host only; Windows path and `folio.fs_safe` guards inspected statically.
