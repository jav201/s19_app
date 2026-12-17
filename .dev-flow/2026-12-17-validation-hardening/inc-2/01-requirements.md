# Requirements, s19_app validation hardening, increment 2

## User stories

**US-VH3.** As a `folio` user inspecting S19 and Intel HEX images through `s19_app/folio_plugin` and HexView, I want the plugin and hex renderer to consume the hardened S19 and HEX validation APIs directly without misleading CRC OK badges or blanket range invalidation, so that triage views match core validation exactly.

## Requirements

### R-VH-010 Single-source S19 and Intel HEX snapshot validation metrics without duplicated HEX replay

- **Story:** US-VH3
- **Statement:** When loading an S19 or Intel HEX firmware image snapshot for the folio plugin, the system shall derive validated memory, conflicting-byte overlap addresses, identical-byte overlap addresses, out-of-order counts, warning counts, sanitized error samples, and sanitized warning samples directly from the hardened core loaders without duplicating record replay, mark contiguous segments with conflict versus identical overlap flags, reject binary non-UTF-8 images having zero parsed records with a structured load error, and set A2L tag overlap conflict flags from conflicting byte overlaps rather than identical overwrites.
- **Pass threshold:** 7/7 hex-uses-core-overlap-and-validated-memory, s19-uses-core-overlap-and-validated-memory, conflict-vs-identical-overlap-separated-on-snapshot-and-segments, error-and-warning-samples-and-counts-populated, binary-non-utf8-zero-record-returns-structured-error, zero-duplicate-replay-logic, and a2l-tag-overlap-conflict-ignores-identical-only-overwrites cases
- **Negative control:** a mutant that puts identical-byte overwrite addresses into conflicting overlap addresses or returns a snapshot for a binary non-UTF-8 S19 with zero parsed records

### R-FPLG-033 Truthful compact Dossier CRC badge and 4-tier severity cues

- **Story:** US-VH3
- **Statement:** When rendering a compact Dossier for a loaded snapshot, the system shall display image format, record count, truthful status showing `CRC OK` in ready style for clean or warning-only images with at least one record, `CRC N/A` for zero-record images, `CRC <n> ERR` for checksum errors, and `IMG ERR` in alert style for non-checksum errors or conflicting overlaps, alongside alert parse-error and conflict-overlap badges, warning identical-overlap and warning badges, dim informational out-of-order counts, conflict-versus-identical segment overlap styling, up to two sanitized error samples (or a leading sanitized warning sample on zero-error images), total decoded byte count, and address span.
- **Pass threshold:** 7/7 clean-shows-crc-ok-ready, crc-error-shows-crc-err-alert, zero-record-shows-crc-na, non-crc-parse-or-integrity-error-shows-img-err-never-crc-ok, conflict-overlap-alert-vs-identical-overlap-warn-and-segment-cue, out-of-order-rendered-dim-info-never-warn, and warning-sample-shown-when-zero-errors cases
- **Negative control:** a mutant that renders `CRC OK` when non-checksum parse errors or conflicting overlaps exist or renders out-of-order counts in warning color

### R-VH-011 Truthful header badges in the interactive inspector screen

- **Story:** US-VH3
- **Statement:** When the interactive firmware inspector screen formats its summary header for a loaded snapshot, the system shall apply the same truthful status rules as the compact Dossier so `CRC OK` never appears on images with parse errors, integrity errors, or conflicting overlaps, show alert badges for parse errors and conflicting overlaps, show warning badges for identical overlaps and warnings, and show informational out-of-order counts in dim style.
- **Pass threshold:** 5/5 clean-header-crc-ok-ready, parse-or-integrity-error-header-img-err-never-crc-ok, conflict-overlap-header-alert-badge, identical-overlap-and-warning-header-warn-badge, and out-of-order-header-dim-info-badge cases
- **Negative control:** a mutant that displays `CRC OK` in the inspector header when non-checksum parse errors or conflicting overlaps exist

### R-VH-012 Offending error and warning sample surfacing in the interactive inspector screen

- **Story:** US-VH3
- **Statement:** When the interactive firmware inspector screen finishes loading an image snapshot (including after single-sibling A2L auto-attachment completes) containing error samples or warning samples and no pending or active query replaces the status strip, the system shall surface the sanitized leading non-empty error sample (with remaining sample count) in alert style or the sanitized leading non-empty warning sample in warning style inside the status strip without raising markup errors on hostile sample text.
- **Pass threshold:** 5/5 error-sample-surfaced-in-alert-status-strip, multiple-error-samples-show-remaining-count, warning-sample-surfaced-in-warn-when-zero-errors, single-sibling-a2l-autoload-preserves-diagnostic-status-strip, and hostile-bracket-and-ansi-sample-sanitized-without-markup-error cases
- **Negative control:** a mutant that displays generic ready text in the status strip instead of the snapshot's offending error samples

### R-VH-013 Per-range Intel HEX validity and valid-dominating S19 HexView memory builder

- **Story:** US-VH3
- **Statement:** When computing HexView memory maps and per-range validity lists for S19 and Intel HEX images, the system shall delegate S19 memory map construction so valid bytes always dominate corrupt-checksum bytes with invalid-only addresses preserved by default, mark only ranges containing an invalid-checksum address as false for both S19 and Intel HEX without blanketing unrelated valid Intel HEX ranges invalid on isolated errors, and preserve fallback behavior for minimal legacy test doubles lacking per-address invalidity sets.
- **Pass threshold:** 6/6 s19-mem-map-valid-dominates-corrupt, s19-mem-map-valid-only-mode-and-legacy-stub, s19-range-validity-per-range-bisect, hex-range-validity-marks-only-corrupt-range-false, hex-non-data-error-does-not-blanket-valid-ranges-false, and hex-legacy-stub-fallback cases
- **Negative control:** a mutant that marks every Intel HEX range invalid whenever any error exists anywhere in the file

## Slice

| Function | File | Requirements |
|---|---|---|
| _format_warning_samples | s19_app/folio_plugin/engine.py | R-VH-010 |
| _build_segments | s19_app/folio_plugin/engine.py | R-VH-010 |
| load_image_snapshot | s19_app/folio_plugin/engine.py | R-VH-010 |
| load_a2l_index | s19_app/folio_plugin/engine.py | R-VH-010 |
| compute_snapshot_status_badge | s19_app/folio_plugin/dossier.py | R-FPLG-033, R-VH-011 |
| _append_segment_narrow | s19_app/folio_plugin/dossier.py | R-FPLG-033 |
| _append_segment_rows | s19_app/folio_plugin/dossier.py | R-FPLG-033 |
| render_compact_dossier | s19_app/folio_plugin/dossier.py | R-FPLG-033 |
| _compute_crc_badge | s19_app/folio_plugin/screen.py | R-VH-011 |
| S19InspectorScreen._build_header_text | s19_app/folio_plugin/screen.py | R-VH-011 |
| S19InspectorScreen._build_load_diagnostic_status | s19_app/folio_plugin/screen.py | R-VH-012 |
| S19InspectorScreen._on_initial_load_complete | s19_app/folio_plugin/screen.py | R-VH-012 |
| S19InspectorScreen._on_a2l_load_complete | s19_app/folio_plugin/screen.py | R-VH-012 |
| build_mem_map_s19 | s19_app/render/hexview.py | R-VH-013 |
| build_range_validity_s19 | s19_app/render/hexview.py | R-VH-013 |
| build_range_validity_hex | s19_app/render/hexview.py | R-VH-013 |
