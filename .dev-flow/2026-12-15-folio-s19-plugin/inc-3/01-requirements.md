# Requirements, S19 folio plugin, increment 3

## User stories

**US-FP6.** As a `folio` user pressing `I` on an S19 or Intel HEX file, I want an interactive Classic Workbench Inspector modal displaying the Top Flash Heatmap, Multi-Line Query List, Master Hit Table, Live Hit Lens, and Stacked Nearby Region Cards, so that I can explore every hit and pinned address in one screen.

**US-FP7.** As an engineer typing multi-line queries inside the S19 Inspector, I want an always-visible 1-row inline notation cheat strip and a `?` Notation Guide overlay with syntax examples, so that I never have to memorize query prefixes or wildcard rules.

**US-FP8.** As an engineer with an accompanying `.a2l` file next to a firmware image, I want the inspector to auto-detect or let me attach an `.a2l` file off the UI thread so that `a:` / `a2l:` rules resolve variable addresses and decoded values cleanly without freezing the terminal.

## Definitions

- **Radius presets:** `NEARBY_RADIUS_PRESETS = (16, 32, 64, 128)` bytes, starting at `DEFAULT_NEARBY_RADIUS = 32`.
- **Sibling A2L discovery cap:** `MAX_SIBLING_A2L_CANDIDATES = 50` regular non-symlink `.a2l` files in `path.parent`, sorted case-insensitively by filename.
- **Query editor keybindings:** `F5`, `Ctrl+R`, and `Ctrl+Enter` run the active query from any focus; `F1` opens the Notation Guide from any focus; `Ctrl+L` opens the A2L Picker from any focus; `Ctrl+B` cycles radius from any focus; single-letter shortcuts `?`, `a`, and `r` activate only when focus is outside editable text inputs so typing `?`, `a:`, and `r:` inside the query editor is never intercepted.
- **Read-only dismiss contract:** pressing `Esc` on `S19InspectorScreen` (with no child modal open) calls `dismiss(False)` so host `folio` knows no files were mutated.
- **Note on `R-FPLG-044`:** increment 3 wires `S19FolioPlugin.open_screen` for supported firmware paths to return `S19InspectorScreen` while preserving `None` return on unsupported or invalid inputs.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-FPLG-046 | When `open_screen` receives a supported firmware `Path`, the system shall lazily import and return an `S19InspectorScreen` modal instance themed from resolved host palette tokens without mutating the caller palette. [US-FP6] | 3/3 cases | a mutant that mutates the caller palette or returns None on a supported `.s19` path |
| R-FPLG-047 | If `open_screen` receives a non-`Path`, an embedded-NUL path, an empty suffix, or an unsupported extension, then the system shall return `None` without importing `textual` or raising an unhandled exception. [US-FP6] | 4/4 invalid inputs | a mutant that eagerly imports `textual` or raises on a `.bin` path in `open_screen` |
| R-FPLG-048 | When `S19InspectorScreen` mounts for a supported firmware file, the system shall load the image snapshot off the UI thread and populate the header summary (sanitized filename, format, record count, truthful CRC badge, total bytes, active A2L status) and Top Flash Heatmap. [US-FP6, US-FP8] | 4/4 elements | a mutant that leaves header metadata blank or omits the Top Flash Heatmap after mount |
| R-FPLG-049 | If loading the target firmware file fails inside `S19InspectorScreen`, then the system shall display a sanitized error notice inside the modal without crashing or blocking dismissal. [US-FP6] | 3/3 failure paths | a mutant that raises an unhandled exception or leaks ANSI escapes on a missing or corrupt file |
| R-FPLG-050 | When rendering the Top Flash Heatmap widget, the system shall display proportional density bars across the image address span with distinct host-palette cues for search hits, pinned addresses, and overlap bins, updating on query runs and width changes. [US-FP6] | 4/4 cues | a mutant that omits pin markers or overlap markers from the rendered Flash Heatmap |
| R-FPLG-051 | When the user triggers query execution (`F5`, `Ctrl+R`, `Ctrl+Enter`, or Run button), the system shall parse and execute the Multi-Line Query List off the UI thread with monotonic generation gating that discards stale out-of-order results. [US-FP6] | 3/3 cases | a mutant that accepts a stale lower-generation query result over a newer run |
| R-FPLG-052 | When a query run finishes inside `S19InspectorScreen`, the system shall populate the Master Hit Table with line number, kind, hex address, sanitized label, match preview, and context snippet and update the status strip with hit counts, card counts, and any syntax, `NO_A2L`, or truncation diagnostic. [US-FP6] | 4/4 outputs | a mutant that drops syntax error diagnostics or omits Master Hit Table rows |
| R-FPLG-053 | When a hit row is selected in the Master Hit Table, the system shall update the Live Hit Lens with host-themed nearby hex and ASCII rows around that hit using theme-neutral byte classes and target or overlap cues. [US-FP6] | 3/3 cases | a mutant that fails to update the Live Hit Lens on hit row selection |
| R-FPLG-054 | When a query run yields pinned address or resolved A2L regions, the system shall render every emitted region simultaneously in the Stacked Nearby Region Cards panel showing source badge, sanitized label, hex address, `OK` or `GAP` or `OVERLAP` status cue, A2L raw and physical value line, and 16-byte aligned color-cued hex and ASCII rows. [US-FP6, US-FP8] | 5/5 elements | a mutant that shows only one nearby card or omits A2L physical values and status badges |
| R-FPLG-055 | When the user cycles the nearby context radius (`r` outside text focus, `Ctrl+B`, or Radius button), the system shall cycle deterministically through `16`, `32`, `64`, and `128` bytes and refresh both the Live Hit Lens and Stacked Nearby Region Cards. [US-FP6] | 4/4 presets | a mutant that leaves the radius fixed at 32 bytes when cycling |
| R-FPLG-056 | While `S19InspectorScreen` is mounted, the system shall display a single-row inline notation cheat strip built from `inline_notation_strip` directly beneath the Query List editor and never intercept `?`, `r`, or `a` typed inside the editor. [US-FP7] | 3/3 invariants | a mutant that omits the inline notation cheat strip or steals `?` from the query editor |
| R-FPLG-057 | When the user opens the Notation Guide (`F1`, `?` outside text focus, or Guide button), the system shall display a centered `NotationGuideModal` listing every row of `build_notation_guide` plus inspector keybindings and dismiss it cleanly on `Esc`, `?`, or `q`. [US-FP7] | 3/3 checks | a mutant that omits `a2l:` or `hex:` rows from `NotationGuideModal` or fails to dismiss on `Esc` |
| R-FPLG-058 | When `S19InspectorScreen` finishes loading an image whose parent folder contains regular non-symlink `.a2l` files, the system shall auto-load a single sibling `.a2l` off the UI thread and report candidate count without auto-attaching multiple siblings. [US-FP8] | 3/3 sibling counts | a mutant that auto-attaches a symlink `.a2l` or guesses arbitrarily among multiple `.a2l` siblings |
| R-FPLG-059 | When the user opens the A2L Picker (`Ctrl+L`, `a` outside text focus, or A2L button), the system shall display up to 50 safe sibling non-symlink `.a2l` candidates alongside manual path entry and detach controls, load a selected `.a2l` off the UI thread, and re-run the active query list automatically. [US-FP8] | 4/4 actions | a mutant that fails to re-run active `a:` rules after attaching an `.a2l` file |
| R-FPLG-060 | If loading an attached `.a2l` file fails inside `S19InspectorScreen`, then the system shall show a sanitized A2L error status and retain the currently loaded firmware snapshot cleanly without crashing. [US-FP8] | 2/2 failure paths | a mutant that clears the loaded image snapshot or crashes on a missing `.a2l` file |
| R-FPLG-061 | When the user presses `Esc` on `S19InspectorScreen` with no child modal active, the system shall dismiss the screen returning strict `bool` `False` without writing to disk or providing an export action. [US-FP6] | 3/3 invariants | a mutant that returns `True` or `None` on `Esc` dismiss |

## Slice

| Function | File | Requirements |
|---|---|---|
| render_heatmap_text | s19_app/folio_plugin/widgets.py | R-FPLG-050 |
| render_nearby_card_text | s19_app/folio_plugin/widgets.py | R-FPLG-053, R-FPLG-054 |
| discover_sibling_a2l_files | s19_app/folio_plugin/widgets.py | R-FPLG-058, R-FPLG-059 |
| QueryEditor | s19_app/folio_plugin/widgets.py | R-FPLG-051, R-FPLG-056 |
| FlashHeatmapBar | s19_app/folio_plugin/widgets.py | R-FPLG-050 |
| NotationCheatStrip | s19_app/folio_plugin/widgets.py | R-FPLG-056 |
| NotationGuideModal | s19_app/folio_plugin/widgets.py | R-FPLG-057 |
| A2LPickerModal | s19_app/folio_plugin/widgets.py | R-FPLG-059 |
| S19InspectorScreen | s19_app/folio_plugin/screen.py | R-FPLG-046, R-FPLG-048, R-FPLG-049, R-FPLG-050, R-FPLG-051, R-FPLG-052, R-FPLG-053, R-FPLG-054, R-FPLG-055, R-FPLG-056, R-FPLG-057, R-FPLG-058, R-FPLG-059, R-FPLG-060, R-FPLG-061 |
| S19FolioPlugin.open_screen | s19_app/folio_plugin/__init__.py | R-FPLG-046, R-FPLG-047 |
