# Requirements, s19_app validation hardening, increment 3

## User stories

**US-VH4.** As an automotive calibration engineer editing and inspecting ECU parameters in `s19_app`, I want the A2L parser and definition resolver to preserve multi-module boundaries, bitmasks, bit operations, virtual markers, address extensions, 64-bit segments, and Position-ordered record-layout byte sizing, so that production A2Ls decode accurately without silent size fallbacks.

## Requirements

### R-VH-014 Child meta preservation in AXIS_DESCR, RECORD_LAYOUT, and COMPU_TAB blocks plus AXIS_PTS extraction

- **Story:** US-VH4
- **Statement:** When parsing A2L sections containing inline header tokens on the `/begin` line of `AXIS_DESCR`, `RECORD_LAYOUT`, `COMPU_TAB`, `COMPU_VTAB`, `COMPU_VTAB_RANGE`, or `AXIS_PTS` blocks, the system shall preserve the trailing `meta` tokens alongside body lines without mutating the section tree, extract all `AXIS_PTS` blocks into `axis_pts` and `axis_pts_by_name` on the parse payload, keep `extract_a2l_tags` returning only `MEASUREMENT` and `CHARACTERISTIC` tags, and capture `COMPU_VTAB_RANGE` tables in `extract_compu_tables`.
- **Pass threshold:** 6/6 single-line-axis-descr-meta-preserved, single-line-record-layout-meta-preserved, single-line-compu-vtab-meta-preserved, compu-vtab-range-extracted, axis-pts-extracted-into-payload-and-excluded-from-extract-a2l-tags, and section-tree-not-mutated cases
- **Negative control:** a mutant that ignores `child["meta"]` inside `AXIS_DESCR` or drops remainder tokens after the layout name in `extract_record_layouts`

### R-VH-015 Nested virtual, dependent, and bit-operation blocks with definition edit guards and scoped overlap checks

- **Story:** US-VH4
- **Statement:** When an A2L `MEASUREMENT` or `CHARACTERISTIC` declares a nested `VIRTUAL` or `VIRTUAL_CHARACTERISTIC` block, a nested `DEPENDENT_CHARACTERISTIC` block, or a nested `BIT_OPERATION` block, the system shall mark `VIRTUAL` and `VIRTUAL_CHARACTERISTIC` tags as `virtual=True`, mark `DEPENDENT_CHARACTERISTIC` tags as `dependent=True` with `virtual=False`, parse `BIT_OPERATION` shift and sign-extend operations into `tag["bit_operation"]`, refuse direct editing of virtual tags (`A2L-DEF-VIRTUAL`) and `BIT_OPERATION` tags (`A2L-DEF-BITOP`) in `a2l_definition`, exclude virtual tags from occupancy overlap checks, and isolate `_shared_with` overlap candidates by `(module_index, address_extension)` preserving same-scope `0x0` write interlocks.
- **Pass threshold:** 8/8 nested-virtual-measurement-and-characteristic-flagged, dependent-characteristic-keeps-ecu-occupancy-and-sets-dependent-flag, bit-operation-inline-and-nested-blocks-parsed, virtual-tag-refused-and-excluded-from-shared-with, bit-operation-tag-refused-with-a2l-def-bitop, distinct-modules-same-address-not-shared, distinct-address-extensions-same-address-not-shared, and same-scope-0x0-write-interlock-preserved cases
- **Negative control:** a mutant that ignores nested `/begin VIRTUAL_CHARACTERISTIC` blocks, silently decodes a `BIT_OPERATION`-shifted parameter without refusal, or reports `shared_with` across two distinct `MODULE` blocks

### R-VH-016 Position-ordered ASAM record-layout byte sizing with MOD_COMMON alignments, COM_AXIS lookup, indirect pointers, 3-token RESERVED, and explicit size_unknown

- **Story:** US-VH4
- **Statement:** When computing ASAM byte footprints (`asam_length`, `size_unknown`, `size_reason`) for `MEASUREMENT`, `CHARACTERISTIC`, and `AXIS_PTS` records, the system shall sort `RECORD_LAYOUT` components stably by ASAM `Position` index, apply `RECORD_LAYOUT` `ALIGNMENT_*` overrides atop enclosing `MOD_COMMON` alignment defaults, support 3-token and 4-token `RESERVED` directives, indirect pointer address types (`PBYTE`, `PWORD`, `PLONG`, `PLONGLONG`), scalar layout headers, `FIX_NO_AXIS_PTS_*`, `AXIS_RESCALE_*`, and per-module `COM_AXIS` `AXIS_PTS_REF` lookup across `AXIS_PTS` blocks, return `(None, False, "")` for virtual objects, and flag uncomputable non-virtual footprints explicitly with `size_unknown=True` and an ASD-STE100 `size_reason` rather than silently defaulting to 1 byte.
- **Pass threshold:** 9/9 out-of-order-position-indices-sorted-for-padding, mod-common-alignment-applied-and-overridden-by-layout, three-token-and-four-token-reserved-sized, indirect-pointer-pword-and-plong-sized, com-axis-ref-resolved-from-axis-pts-block, fix-no-axis-pts-and-axis-rescale-sized, virtual-returns-none-size-unknown-false, unknown-layout-or-datatype-sets-size-unknown-true-never-1-byte, and legacy-tag-length-and-walker-unchanged cases
- **Negative control:** a mutant that walks `compute_asam_layout_span` in body order ignoring `Position`, ignores `MOD_COMMON` alignments, or returns 1 byte instead of `(None, True, reason)` for an undefined `RECORD_LAYOUT`

### R-VH-017 Per-module scoping, address extensions, calibration offsets, unresolved includes, and VARIABLES region classification

- **Story:** US-VH4
- **Statement:** When parsing an A2L file into the marshal-safe tree payload with derived maps kept last, the system shall record enclosing `module` and `module_index`, `ECU_ADDRESS_EXTENSION` (`address_extension`), per-module signed `ECU_CALIBRATION_OFFSET` (`calibration_offset` and bounded `effective_address` on `CHARACTERISTIC` and `AXIS_PTS`), `start_line`, `address_type`, `axis_pts_refs`, per-module `modules` metadata, per-module `mod_common_alignments` keyed by stringified module index, and sanitized `unresolved_includes` entries for every `/include` directive, classifying `VARIABLES`, `VARIABLE`, `SERAM`, and `PRG_RESERVED` segments as `"ram"` and `FLASH`, `ROM`, `EEPROM`, `EPROM`, `CODE`, `CALIBRATION_VARIABLES`, `PRG_CODE`, and `PRG_DATA` segments as `"flash"` scoped by module and address extension.
- **Pass threshold:** 7/7 multi-module-tags-and-segments-scoped-separately, ecu-address-extension-parsed-and-isolated, ecu-calibration-offset-shifts-characteristic-and-axis-pts-not-measurement, unresolved-includes-captured-with-line-target-and-module, variables-usage-classified-as-ram, eeprom-and-prg-data-classified-as-flash, and parse-payload-round-trips-through-a2l-cache-codec cases
- **Negative control:** a mutant that checks only `"VARIABLE"` instead of `"VARIABLES"` in `classify_address`, shifts `MEASUREMENT` addresses by `ECU_CALIBRATION_OFFSET`, or omits `/include` targets from `unresolved_includes`

### R-A2L-036.13 64-bit MEMORY_SEGMENT address bounds and MEMORY_LAYOUT segment extraction

- **Story:** US-VH4
- **Statement:** When extracting memory regions from `MEMORY_SEGMENT` and `MEMORY_LAYOUT` blocks, the system shall parse unsigned and signed ASCII numbers up to 16 hex digits or 20 decimal digits, accept spans satisfying `base >= 0`, `size > 0`, and `base + size <= 2**64` clearing `base` and `size` to `None` above `2**64` or on malformed bounds, extract `ECU_ADDRESS_EXTENSION` without leaking it into `offset`, record `module`, `module_index`, `address_extension`, `start_line`, and `source_section`, and map `MEMORY_LAYOUT` `PRG_CODE` and `PRG_DATA` to `FLASH` and `PRG_RESERVED` to `RAM`.
- **Pass threshold:** 7/7 64-bit-segment-at-2-to-64-accepted, 64-bit-segment-above-2-to-64-rejected, 17-hex-digit-address-rejected, memory-layout-prg-code-data-reserved-extracted, address-extension-not-leaked-into-offset, per-module-segment-metadata-populated, and legacy-32-bit-segments-preserved cases
- **Negative control:** a mutant that rejects valid 64-bit segments ending above `2**32` or ignores `/begin MEMORY_LAYOUT` blocks

### R-A2L-READ.68 ASAP2 1.7 byte-order support with word-swapped bitmask mapping and direct-edit guard

- **Story:** US-VH4
- **Statement:** When an A2L `MEASUREMENT`, `CHARACTERISTIC`, `RECORD_LAYOUT`, or `MOD_COMMON` declares a `BYTE_ORDER` value, the system shall accept `MSB_FIRST`, `MSB_LAST`, `BIG_ENDIAN`, `LITTLE_ENDIAN`, `MSB_FIRST_MSW_LAST`, and `MSB_LAST_MSW_FIRST` case-insensitively without emitting a byte-order parse error or clearing `address`, record the canonical uppercase token in `tag["asam_byte_order"]`, reject unrecognized byte-order words with `Line <n>: BYTE_ORDER <word> is not a byte order`, map scalar `BIT_MASK` bytes accurately across all four ASAP2 1.7 byte orders in `_selected_bits`, and refuse direct scalar read or write of word-swapped byte orders (`A2L-DEF-BYTEORDER`) instead of silently treating them as little-endian.
- **Pass threshold:** 6/6 msb-first-msw-last-and-msb-last-msw-first-accepted-without-parse-error, invalid-byte-order-still-rejected-with-error-and-none-address, asam-byte-order-inherited-own-layout-module, selected-bits-accurate-for-word-swapped-uword-and-ulong, direct-decode-and-definition-refuse-word-swapped-byte-order, and standard-big-and-little-decode-unchanged cases
- **Negative control:** a mutant that rejects `MSB_LAST_MSW_FIRST` as not a byte order or silently unpacks a `MSB_FIRST_MSW_LAST` `ULONG` as plain little-endian

## Slice

| Function | File | Requirements |
|---|---|---|
| _normalize_byte_order | s19_app/tui/a2l.py | R-A2L-READ.68 |
| _build_section_tree_into | s19_app/tui/a2l.py | R-VH-017 |
| _parse_record_layout_items | s19_app/tui/a2l.py | R-VH-014, R-VH-016 |
| extract_record_layouts | s19_app/tui/a2l.py | R-VH-014, R-VH-016 |
| extract_compu_tables | s19_app/tui/a2l.py | R-VH-014 |
| _a2l_number | s19_app/tui/a2l.py | R-A2L-036.13 |
| extract_memory_segments | s19_app/tui/a2l.py | R-A2L-036.13, R-VH-017 |
| classify_address | s19_app/tui/a2l.py | R-VH-017 |
| extract_module_metadata | s19_app/tui/a2l.py | R-VH-017 |
| extract_mod_common_alignments | s19_app/tui/a2l.py | R-VH-016, R-VH-017 |
| _parse_bit_operation_block | s19_app/tui/a2l.py | R-VH-015 |
| compute_asam_layout_span | s19_app/tui/a2l.py | R-VH-016 |
| extract_axis_pts | s19_app/tui/a2l.py | R-VH-014, R-VH-016, R-VH-017 |
| _decode_scalar | s19_app/tui/a2l.py | R-A2L-READ.68 |
| _decode_raw_value | s19_app/tui/a2l.py | R-A2L-READ.68 |
| _encode_curve_record_bytes | s19_app/tui/a2l.py | R-A2L-READ.68 |
| encode_physical_to_raw_bytes | s19_app/tui/a2l.py | R-A2L-READ.68 |
| extract_a2l_tags | s19_app/tui/a2l.py | R-VH-014, R-VH-015, R-VH-016, R-VH-017, R-A2L-READ.68 |
| extract_declared_spans | s19_app/tui/a2l.py | R-VH-017 |
| parse_a2l_file | s19_app/tui/a2l.py | R-VH-014, R-VH-016, R-VH-017, R-A2L-036.13 |
| _walk_nodes | s19_app/tui/a2l_definition.py | R-VH-015 |
| _walk_object_node | s19_app/tui/a2l_definition.py | R-VH-015 |
| _walk_declared_span | s19_app/tui/a2l_definition.py | R-VH-015 |
| _walk_axis_pts_node | s19_app/tui/a2l_definition.py | R-VH-015 |
| _describe_one | s19_app/tui/a2l_definition.py | R-VH-015, R-A2L-READ.68 |
| _describe_array | s19_app/tui/a2l_definition.py | R-VH-015, R-A2L-READ.68 |
| _selected_bits | s19_app/tui/a2l_definition.py | R-A2L-READ.68 |
| _shared_with | s19_app/tui/a2l_definition.py | R-VH-015 |
| describe_definitions | s19_app/tui/a2l_definition.py | R-VH-015 |
| describe_in_context | s19_app/tui/a2l_definition.py | R-VH-015 |
| build_describe_context | s19_app/tui/a2l_definition.py | R-VH-015 |
