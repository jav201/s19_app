# Requirements, S19 folio plugin, increment 2

## User stories

**US-FP4.** As a `folio` user moving the cursor across S19 and Intel HEX files, I want a compact, host-themed, width-bounded Dossier summary showing format, records, CRC and error status, segment occupancy bars with overlap cues, top ASCII strings, and a head byte sample, so that I can triage images instantly without blocking navigation.

**US-FP5.** As a user with both `folio` and `s19tool` installed in the same Python environment, I want `s19tool` to advertise the S19 Inspector through the standard `folio.plugins` entry-point group without coupling `s19_app` to `folio`, so that plugin discovery works automatically and stays fault-isolated.

## Definitions

- **Host palette tokens:** the twelve read-only keys supplied by `folio` (`ground`, `panel`, `elevated`, `ink`, `dim`, `accent`, `source`, `ready`, `warn`, `alert`, `track`, `selected`), each validated as a safe Rich hex color (`#RRGGBB`) or falling back to a default dark-safe hex color.
- **Dossier caps:** `MIN_DOSSIER_WIDTH = 20`, `MAX_DOSSIER_LINES = 40`, `MAX_DOSSIER_FILE_BYTES = 8388608` (8 MiB fast-triage cap), `DEFAULT_DOSSIER_MAX_SEGMENTS = 6`, `DEFAULT_DOSSIER_MAX_ASCII = 4`, `DEFAULT_DOSSIER_HEAD_BYTES = 16`.
- **Plugin v1 metadata:** `api_version = 1`, `id = "s19"`, `label = "S19 Inspector"`, `extensions = (".hex", ".ihex", ".mot", ".s19", ".s28", ".s37", ".srec")`.
- **Entry-point declaration:** `[project.entry-points."folio.plugins"]` mapping `s19` to `"s19_app.folio_plugin:create_plugin"` in `pyproject.toml`.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-FPLG-032 | When resolving a host palette mapping, the system shall return all twelve palette keys with validated `#RRGGBB` color values using built-in defaults for missing or malformed entries without mutating the caller mapping. [US-FP4] | 4/4 cases | a mutant that accepts invalid color strings or mutates the caller palette |
| R-FPLG-033 | When rendering a compact Dossier for a loaded snapshot, the system shall include image format, record count, CRC validity summary, integrity or out-of-order counts, total decoded byte count, and address span. [US-FP4] | 5/5 fields | a mutant that omits CRC error count or image format from the Dossier header |
| R-FPLG-034 | When rendering contiguous segments in a compact Dossier, the system shall display up to the configured segment limit with address range, byte size, proportional occupancy bar, overflow count indicator, and `!OVL` overlap marker. [US-FP4] | 4/4 segment cases | a mutant that omits the `!OVL` overlap cue or ignores the segment limit |
| R-FPLG-035 | When rendering a compact Dossier for a non-empty snapshot, the system shall include up to the configured limit of top printable ASCII strings and a head byte sample showing hex bytes and printable ASCII preview. [US-FP4] | 3/3 sections | a mutant that omits top ASCII strings or the head byte sample |
| R-FPLG-036 | When rendering a compact Dossier, the system shall clamp width to at least 20 columns, keep every output line within the clamped width, cap output at 40 lines, and emit Rich Text with no `Style.link` or `Style.meta` entries. [US-FP4] | 4/4 bounds | a mutant that exceeds the width or 40-line cap or injects a style link |
| R-FPLG-037 | If a loaded snapshot contains zero decoded bytes, then the system shall render a concise empty-image Dossier summary without dividing by zero. [US-FP4] | 2/2 empty formats | a mutant that divides by zero on an empty S19 or HEX snapshot |
| R-FPLG-038 | If loading a supported firmware file for Dossier preview fails or exceeds the 8 MiB fast-triage cap, then the system shall return a compact sanitized notice renderable without raising an unhandled exception. [US-FP4] | 4/4 error cases | a mutant that raises an unhandled exception or parses files above 8 MiB in Dossier preview |
| R-FPLG-039 | When displaying file names, error samples, or decoded ASCII text in a compact Dossier, the system shall strip terminal escape sequences, C0/C1 controls, and Unicode bidirectional override marks. [US-FP4] | 3/3 hostile inputs | a mutant that leaves ANSI escape sequences inside Dossier error or ASCII lines |
| R-FPLG-040 | The system shall expose a duck-typed plugin class with `api_version` equal to `1`, `id` equal to `"s19"`, `label` equal to `"S19 Inspector"`, `extensions` equal to the seven supported firmware extensions, and callable `matches`, `render_dossier`, and `open_screen` methods. [US-FP5] | 7/7 attributes | a mutant that sets `api_version` to 2 or removes a required plugin method |
| R-FPLG-041 | When matching a local path with a supported S19 or Intel HEX extension in any letter case, the system shall return strict `bool` `True` without reading file contents. [US-FP5] | 7/7 extensions | a mutant that returns a non-bool truthy value or rejects uppercase `.S19` |
| R-FPLG-042 | If the path passed to the plugin matcher is not a `Path`, has an unsupported extension, has an empty suffix, or contains a NUL byte, then the system shall return strict `bool` `False` without raising an unhandled exception. [US-FP5] | 4/4 hostile paths | a mutant that raises on non-Path or embedded-NUL path inputs |
| R-FPLG-043 | If the path passed to the plugin Dossier renderer is not a `Path` or does not match a supported firmware extension, then the system shall return `None` without raising an unhandled exception. [US-FP4, US-FP5] | 3/3 non-matching inputs | a mutant that attempts to parse an unsupported `.bin` file in Dossier rendering |
| R-FPLG-044 | The system shall provide a plugin factory returning a valid plugin instance whose screen opener returns `None` without raising in increment 2 and declare the `folio.plugins` entry point mapping `s19` to `s19_app.folio_plugin:create_plugin`. [US-FP5] | 3/3 checks | a mutant that removes the `folio.plugins` entry point or returns a non-plugin from the factory |
| R-FPLG-045 | When importing the plugin package or executing `matches` and `render_dossier`, the system shall import neither `folio`, nor `textual`, nor the TUI shell package. [US-FP4, US-FP5] | 3/3 forbidden modules | a mutant that eagerly imports `textual` or `folio` inside the plugin package |

## Slice

| Function | File | Requirements |
|---|---|---|
| resolve_palette | s19_app/folio_plugin/dossier.py | R-FPLG-032 |
| render_compact_dossier | s19_app/folio_plugin/dossier.py | R-FPLG-032, R-FPLG-033, R-FPLG-034, R-FPLG-035, R-FPLG-036, R-FPLG-037, R-FPLG-039 |
| render_dossier_for_path | s19_app/folio_plugin/dossier.py | R-FPLG-032, R-FPLG-036, R-FPLG-038, R-FPLG-039, R-FPLG-043 |
| S19FolioPlugin | s19_app/folio_plugin/__init__.py | R-FPLG-040, R-FPLG-041, R-FPLG-042, R-FPLG-043, R-FPLG-044, R-FPLG-045 |
| create_plugin | s19_app/folio_plugin/__init__.py | R-FPLG-044, R-FPLG-045 |
| entry-points declaration | pyproject.toml | R-FPLG-044 |
