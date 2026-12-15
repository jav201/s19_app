# Increment plan

Commission (operator, Round 8 Prototype Verdict and Design 1 Query Notation approval): build the S19 / Intel HEX + A2L Inspector plugin inside `s19_app` and register it under `[project.entry-points."folio.plugins"]` as `s19 = "s19_app.folio_plugin:create_plugin"` so `folio` v2.3 discovers and hosts it with zero reverse dependency on `folio`.

Locked UX decisions (Round 8 Prototype Verdict):
- Base screen: Option A (Classic Workbench Inspector, Textual `ModalScreen`, dismissed with `Esc` returning `False`).
- Dossier preview: Option A (compact) with Format/Records/CRC summary, Segments with occupancy bars and `!OVL` overlap cues, Top ASCII strings, and Head Sample, styled via host read-only palette tokens.
- ASCII and HEX search surface: Option B with Top Flash Heatmap, Multi-Line Unified Query List, Master Hit Table, and Live Hit Lens.
- Nearby address list workflow: Option A with Stacked Nearby Region Cards showing all pinned hex addresses and resolved A2L labels simultaneously with configurable `+-N` byte radius and `OK` / `GAP` / `OVERLAP` cues.
- Unified Query Notation (Design 1): one independent rule per non-empty line (`[prefix:]pattern [# optional label]`), blank lines and `#` full-line comments ignored; plain ASCII or `txt:` / `t:`, ASCII glob `glob:` / `g:`, ReDoS-guarded ASCII regex `re:` / `r:` and case-sensitive `re!:` / `r!:`, cross-record hex bytes `hex:` / `h:` with `??` wildcards, memory address `addr:` or `0x` / `0X`, and A2L glob label `a2l:` / `a:`.
- Mandatory search notation ergonomics: always-visible 1-row inline notation cheat strip beneath the query editor plus a `?` Notation Guide overlay/modal accessible during search.
- Export scope: none in this batch (no export action in the inspector).

Facts at E0:
- `s19_app` `main` (`98167f438`) ships `rich>=13.0`, `textual>=8.2.8,<9`, `markdown-it-py>=3`, and `requires-python = ">=3.11"`; zero new runtime dependencies are needed.
- Frozen engine modules (`s19_app/core.py`, `s19_app/hexfile.py`, `s19_app/range_index.py`, `s19_app/validation/`, `s19_app/tui/a2l.py`, `s19_app/tui/mac.py`, `s19_app/tui/color_policy.py`) stay strictly read-only and unmodified (`tests/test_engine_unchanged.py`).
- Reusable read-only primitives verified on `main`: `S19File` (`get_memory_ranges`, `get_overlap_addresses`, `get_errors`, `get_out_of_order_records`, `records`), `IntelHexFile` (`memory`, `get_ranges`, `get_errors`, `records`), `s19_app.render.hexview` (`build_mem_map_s19`, `_hex_byte_style`), `s19_app.range_index` (`build_sorted_range_index`, `address_in_sorted_ranges`, `range_in_sorted_ranges`), `s19_app.tui.a2l_parse.parse_a2l_file`, `s19_app.tui.a2l_cache`, `s19_app.tui.a2l_extract.enrich_a2l_tags_with_values`, `s19_app.utils.safe_text`, and `s19_app.tui.capped_text_area.CappedTextArea`.
- `folio.plugins` v1 contract requires `api_version == 1`, `id`, `label`, optional `extensions`, `matches(path) -> bool`, `render_dossier(path, width, pal) -> RenderableType | None`, `open_screen(path, pal) -> Screen | None`, and read-only host palette tokens (`ground`, `panel`, `elevated`, `ink`, `dim`, `accent`, `source`, `ready`, `warn`, `alert`, `track`, `selected`).
- Standing repository law guards that must stay green at every increment: `tests/test_engine_unchanged.py`, `tests/test_deps_seam_law.py`, `tests/test_import_census.py` (measuring any new `safe_text` consumers), `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES` bumped for added test files; no unregistered `AT-`/`TC-` tokens), `tests/test_suite_hygiene.py`, `tests/test_ci_green_inc4_records_privacy.py`, `tests/test_requirements_canon.py`, `tests/test_docs_canon.py`, and `python -m compileall -q -f s19_app tests` on Python 3.11+.

| Increment | Stories | Scope | Order | Shared interfaces |
|---|---|---|---|---|
| inc-1 | US-FP1, US-FP2, US-FP3 | Build the Design 1 unified multi-line query parser (`s19_app/folio_plugin/query.py`) with ReDoS guard and notation guide specs, plus the read-only S19/HEX + A2L inspection engine (`s19_app/folio_plugin/engine.py`) for decoded snapshot loading, bounded ASCII/glob/regex/hex search, Flash Heatmap binning, and Stacked Nearby Region extraction with A2L enrichment | 1 | `ParsedQueryLine`, `QuerySpec`, `NotationHint`, `ImageSnapshot`, `SearchHit`, `HeatmapBin`, `NearbyRegion`, `QueryRunResult` |
| inc-2 | US-FP4, US-FP5 | Build the Option A compact Dossier renderer (`s19_app/folio_plugin/dossier.py`) and the duck-typed `FolioPlugin` v1 plugin class and factory (`s19_app/folio_plugin/__init__.py`), and register `[project.entry-points."folio.plugins"]` in `pyproject.toml` | 2 | `S19FolioPlugin`, `create_plugin`, `render_compact_dossier`, `resolve_palette` |
| inc-3 | US-FP6, US-FP7, US-FP8 | Build the Option A + B interactive Workbench Inspector `ModalScreen` (`s19_app/folio_plugin/screen.py`, `s19_app/folio_plugin/widgets.py`) with Top Flash Heatmap, `CappedTextArea` Multi-Line Query List, always-visible 1-row inline notation cheat strip, `?` Notation Guide overlay, Master Hit Table, Live Hit Lens, Stacked Nearby Region Cards, sibling `.a2l` picker, and wire `S19FolioPlugin.open_screen` in `s19_app/folio_plugin/__init__.py` | 3 | `S19InspectorScreen`, `NotationGuideModal`, `S19FolioPlugin.open_screen` |

## User stories

**US-FP1.** As an embedded engineer browsing firmware images in `folio`, I want a consistent multi-line query notation supporting plain ASCII, glob, regex, hex bytes with wildcards, hex memory addresses, and A2L labels, so that I can evaluate a file against a saved checklist of search terms in one pass.

**US-FP2.** As an embedded engineer inspecting S19 and Intel HEX files, I want fast bounded search across decoded contiguous flash memory (crossing record boundaries) plus a binned Flash Heatmap with hit and pin markers, so that I can locate strings, byte signatures, and overlaps without opening the full editor.

**US-FP3.** As an embedded engineer checking calibration addresses and A2L variables, I want nearby memory region snapshots (`+-N` bytes) with `OK`, `GAP`, and `OVERLAP` status and decoded A2L raw/physical values, so that I can cherry-pick the right firmware image before jumping into `s19tui`.

**US-FP4.** As a `folio` user moving the cursor across S19 and Intel HEX files, I want a compact, host-themed, width-bounded Dossier summary showing format, records, CRC/error status, segment occupancy bars with overlap cues, top ASCII strings, and a head byte sample, so that I can triage images instantly without blocking navigation.

**US-FP5.** As a user with both `folio` and `s19tool` installed in the same Python environment, I want `s19tool` to advertise the S19 Inspector through the standard `folio.plugins` entry-point group without coupling `s19_app` to `folio`, so that plugin discovery works automatically and stays fault-isolated.

**US-FP6.** As a `folio` user pressing `I` on an S19 or Intel HEX file, I want an interactive Classic Workbench Inspector modal displaying the Top Flash Heatmap, Multi-Line Query List, Master Hit Table, Live Hit Lens, and Stacked Nearby Region Cards, so that I can explore every hit and pinned address in one screen.

**US-FP7.** As an engineer typing multi-line queries inside the S19 Inspector, I want an always-visible 1-row inline notation cheat strip and a `?` Notation Guide overlay with syntax examples, so that I never have to memorize query prefixes or wildcard rules.

**US-FP8.** As an engineer with an accompanying `.a2l` file next to a firmware image, I want the inspector to auto-detect or let me attach an `.a2l` file off the UI thread so that `a:` / `a2l:` rules resolve variable addresses and decoded values cleanly without freezing the terminal.
