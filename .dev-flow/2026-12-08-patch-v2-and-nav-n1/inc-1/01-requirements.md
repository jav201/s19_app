# Inc 1 Requirements — Pure 4-Base Transcoder & Adaptive V2 Sheet Model

- **Batch:** `2026-12-08-patch-v2-and-nav-n1`
- **Increment:** `inc-1`
- **User Stories:** `US-PE-V2-1`, `US-PE-V2-2`
- **US-PE-V2-1:** As a calibration engineer editing A2L variables in Patch Editor, I see live `Physical`, `Raw Dec`, `Raw Hex`, and `UTF-8` representations (`Before -> After`) plus surrounding S19 memory context across scalars, ASCII strings, enums, bit masks, curves, and maps, and can enter new values directly in any of the four bases.
- **US-PE-V2-2:** As a calibration engineer, the Patch Editor sheet fits my terminal with zero horizontal scrollbar and places the live 4-base editor directly alongside the selected row or bench cell instead of behind a cramped bottom input or detached Inspector tab.
- **Target Source Files (1/4):**
  - `s19_app/tui/patch_four_base.py` *(new, C-7 pure — zero Textual imports, zero raw hex literals)*

## EARS Requirements

### R-PE-V2.1 — Live 4-base `Before -> After` snapshot for scalar, enum, and bit-mask rows
- **Story:** `US-PE-V2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M1`):** Drop `before_bytes != after_bytes` change detection in `four_base_for_row` so `changed` stays `False`.
- **Statement:** When `four_base_for_row(row, preview, state=None)` inspects a scalar (`number`), `enum`, or `bit mask` `SheetRow`, the system shall return an immutable `FourBasePair` carrying synchronized `Before` and `After` values for Physical (`phys_before`/`phys_after`), Raw Decimal (`dec_before`/`dec_after`), Raw Hex (`hex_before`/`hex_after`), and UTF-8 preview (`utf_before`/`utf_after`), together with exact `before_bytes`, `after_bytes`, `changed`, and `verdict_text`.

### R-PE-V2.2 — Live 4-base snapshot for ASCII / UTF-8 text rows
- **Story:** `US-PE-V2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M2`):** Omit NUL-padding suffix in `format_utf(..., is_text=True)` for shorter-than-span ASCII strings.
- **Statement:** When `four_base_for_row(row, preview, state=None)` inspects a `text` (`ASCII`) `SheetRow`, the system shall format `dec_before`/`dec_after` as unsigned decimal byte lists, `hex_before`/`hex_after` as uppercase spaced hex bytes, and `utf_before`/`utf_after` as quoted UTF-8 strings reporting any trailing NUL padding count (`+<n> NUL`).

### R-PE-V2.3 — Live 4-base snapshot for Curve, Map, and Array bench cursor cells
- **Story:** `US-PE-V2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M3`):** Ignore `state.runs` byte-offset matching for `COLUMN_DIR` maps so the cursor cell address falls back to the wrong row-major offset.
- **Statement:** When `four_base_for_row(row, preview, state)` inspects a `curve`, `map`, or `array` `SheetRow` with a `BenchState`, the system shall decode the active cursor element's exact `Before` and `After` values across Physical, Raw Decimal, Raw Hex, and UTF-8 matching the definition's datatype and byte order, resolve the element's byte address from `state.runs` when present, and expose `bench_tool`.

### R-PE-V2.4 — Bidirectional base input transcoding (`dec`, `hex`, `utf` to physical/text)
- **Story:** `US-PE-V2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M4`):** Swap big-endian and little-endian byte order during `hex` decoding in `decode_base_input`.
- **Statement:** When `decode_base_input(row, user_text, base)` receives valid input in `"phys"`, `"dec"`, `"hex"`, or `"utf"` for a scalar (`LINEAR`, `IDENTICAL`, `FLOAT32_IEEE`, integer) or `text` row, the system shall convert the input deterministically using the definition's datatype, byte order, and conversion formula into the equivalent canonical text for `encode_definition` with error `None`.

### R-PE-V2.5 — Fail-closed rejection and control-character scrubbing for hostile inputs
- **Story:** `US-PE-V2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M5`):** Allow odd-length non-hex or oversized UTF-8 bytes through `decode_base_input` without returning an error string.
- **Statement:** If `decode_base_input` receives malformed hex characters, a hex byte span exceeding the definition's byte length, a non-integer or out-of-range raw decimal, a UTF-8 sequence exceeding the definition's byte span, or if any formatted preview encounters C0/C1 control characters or Rich markup tokens (`[bold red]...[/]`), then the system shall refuse invalid input fail-closed with a non-empty error message and replace C0/C1 control characters while rendering brackets literally (`C-17`).

### R-PE-V2.6 — S19 surrounding memory context (`WAS` vs `NOW` with lead and trail bytes)
- **Story:** `US-PE-V2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M6`):** Omit the `underline` changed-byte emphasis on differing `NOW` bytes in `render_memory_context`.
- **Statement:** When `render_memory_context(pair, width)` formats a `FourBasePair`, the system shall return three plain `rich.text.Text` lines (`S19 MEMORY @ <addr> (<n> B)`, `WAS <lead> │ <before> │ <trail>`, and `NOW <lead> │ <after> │ <trail>`) displaying `--` for unmapped bytes and styling every byte where `after != before` with changed emphasis.

### R-PE-V2.7 — Zero-horizontal-scroll V2 column widths and adaptive `Limits` track
- **Story:** `US-PE-V2-2`
- **Pass threshold:** `3/3`
- **Negative control (`M7`):** Hardcode `fit_v2_widths` to `GRID_WIDTH` (143) so `v2_header_line` overflows narrow viewports.
- **Statement:** When `fit_v2_widths(view_width)` computes V2 left-pane column widths for any `view_width >= 48`, the system shall keep `v2_header_line(widths).cell_len <= view_width`, keep `v2_row_line(...)` and `v2_detail_lines(...)` within `view_width`, and render `adaptive_limits_cell(row, value, width, tone)` with the `├…┤` track whenever `width >= 15` and compact `lo…hi` form when narrower.

### R-PE-V2.8 — Pure C-7 isolation and zero raw hex color literals
- **Story:** `US-PE-V2-2`
- **Pass threshold:** `3/3`
- **Negative control (`M8`):** Add a raw `#123456` hex string literal or `textual` import to `s19_app/tui/patch_four_base.py`.
- **Statement:** The system shall keep `s19_app/tui/patch_four_base.py` free of `textual` imports, file I/O, and raw `#RRGGBB` color literals by consuming semantic color constants solely from `s19_app.tui.insight_style` and `s19_app.tui.definition_sheet`.
