# Interfaces, s19_app validation hardening, increment 3

All newly introduced keys in the `parse_a2l_file(...)` payload MUST use only marshal-safe primitives (`dict` with `str` keys, `list`, `tuple`, `str`, `bytes`, `int`, `float`, `bool`, `None`) so `s19_app/tui/a2l_cache_codec.py::encode_records` round-trips cleanly.

## 1. `s19_app/tui/a2l.py`

### Constants & Byte Orders (`R-A2L-READ.68`)
- `BYTE_ORDER_TOKENS`: `frozenset({"MSB_FIRST", "MSB_LAST", "BIG_ENDIAN", "LITTLE_ENDIAN", "MSB_FIRST_MSW_LAST", "MSB_LAST_MSW_FIRST"})`
- `_normalize_byte_order(token: Optional[str]) -> Optional[str]`:
  - `"MSB_FIRST"`, `"BIG_ENDIAN"` -> `"big"`
  - `"MSB_LAST"`, `"LITTLE_ENDIAN"` -> `"little"`
  - `"MSB_FIRST_MSW_LAST"` -> `"msb_first_msw_last"`
  - `"MSB_LAST_MSW_FIRST"` -> `"msb_last_msw_first"`
  - anything else -> `None`
- `_decode_scalar(raw: bytes, decode_type: str, decode_endian: str) -> Any`:
  - Rejects any `decode_endian not in ("big", "little")` by returning `None` (never silently decoding word-swapped data as little-endian).
- `encode_physical_to_raw_bytes(tag, physical_value, compu_methods_by_name, compu_tabs_by_name, record_layouts_by_name)`:
  - When `effective_byte_order not in ("big", "little")`, returns `(None, f"Unsupported byte order: {endian}")` without encoding wrong byte order.

### Section Tree & Unresolved Includes (`R-VH-017`)
- `_build_section_tree_into(path: Path, progress: Optional[A2LProgress], errors: _CappedErrors, unresolved_includes: Optional[list[dict]] = None) -> list[dict]`:
  - Optional `unresolved_includes` sink (default `None` preserves existing 3-arg callers).
  - On `/include <target>`, in addition to appending the existing `Line <n>: /include <word> is not read` diagnostic to `errors`, appends `{"line": pending_include_line, "target": _echo_word(_unquote(word)), "module": enclosing_module_name}` to `unresolved_includes` when provided (capped at 1000 entries to prevent DoS on pathological files).

### Child `meta` Preservation & Table Extraction (`R-VH-014`, `R-VH-016`)
- `_parse_record_layout_items(lines: list[str]) -> dict`:
  - Parses all ASAM MCD-2 MC `RECORD_LAYOUT` body lines into a marshal-safe dict:
    - `"layout_items"`: `list[dict]` where each item has `{"position": int, "keyword": str, "datatype": str, "addr_type": str, "count": int, "max_pairs": Optional[int]}`
    - `"alignments"`: `dict[str, int]` (valid positive power-of-two / `>= 1` `ALIGNMENT_*` overrides; malformed values mark `"invalid_alignment": True`)
    - `"fix_no_axis_pts"`: `dict[str, int]` mapping axis suffix (`"X"`, `"Y"`, `"Z"`, `"4"`, `"5"`) -> positive int
    - `"has_unmodeled"`: `bool`
  - Supported layout keywords:
    - `FNC_VALUES <pos> <datatype> [<IndexMode>] [<AddrType>]`
    - `AXIS_PTS_{X,Y,Z,4,5} <pos> <datatype> [<IndexIncr>] [<AddrType>]`
    - `AXIS_RESCALE_{X,Y,Z,4,5} <pos> <datatype> <MaxNoOfRescalePairs> [<IndexIncr>] [<AddrType>]`
    - Scalar headers (`count=1`): `NO_AXIS_PTS_{X,Y,Z,4,5}`, `NO_RESCALE_{X,Y,Z,4,5}`, `SRC_ADDR_{X,Y,Z,4,5}`, `OFFSET_{X,Y,Z,4,5}`, `SHIFT_OP_{X,Y,Z,4,5}`, `DIST_OP_{X,Y,Z,4,5}`, `RIP_ADDR_{W,X,Y,Z,4,5}`, `IDENTIFICATION`
    - `RESERVED <pos> <datasize>` (3-token ASAM standard, `count=1`, accepting `BYTE`/`WORD`/`LONG`/`LONGLONG`/`INT64`/`UINT64`/`UBYTE`/`SBYTE`/`UWORD`/`SWORD`/`ULONG`/`SLONG`/`A_UINT64`/`A_INT64`/`FLOAT16_IEEE`/`FLOAT32_IEEE`/`FLOAT64_IEEE`) and `RESERVED <pos> <datatype> <IndexCount>` (4-token extension with positive int `IndexCount`)
    - `FIX_NO_AXIS_PTS_{X,Y,Z,4,5} <count>` (zero-byte directive supplying axis point count)
    - `ALIGNMENT_{BYTE,WORD,LONG,INT64,FLOAT16_IEEE,FLOAT32_IEEE,FLOAT64_IEEE} <N>`
    - Zero-byte flags skipped cleanly: `STATIC_RECORD_LAYOUT`, `STATIC_ADDRESS_OFFSETS`, `BYTE_ORDER <bo>`, standalone `DIRECT`
- `extract_record_layouts(sections: list[dict]) -> dict[str, dict]`:
  - Reads `section["meta"]`, parses `layout_name, rest = _parse_first_field(meta)`.
  - Builds effective `layout_lines = ([rest] if rest.strip() else []) + list(section.get("lines") or [])` without mutating `section["lines"]`.
  - Preserves existing keys `name`, `tokens`, `lines`, `byte_order` AND adds `"layout_items"`, `"alignments"`, `"fix_no_axis_pts"`, `"invalid_alignment"`, `"has_unmodeled"`, `"module"`, `"module_index"` from `_parse_record_layout_items(layout_lines)`.
- `extract_compu_tables(sections: list[dict]) -> dict[str, dict]`:
  - Extracts `COMPU_TAB`, `COMPU_VTAB`, and `COMPU_VTAB_RANGE`.
  - Reads trailing tokens from `section["meta"]` after `table_name` and optional quoted `long_identifier`, prepending them before `section["lines"]` (without mutating `section["lines"]`) so single-line `/begin COMPU_VTAB VT "" TAB_VERB 2 0 "OFF" 1 "ON"` extracts `kind="TAB_VERB"` and all numeric/verbal pairs (and for `COMPU_VTAB_RANGE`, triples `(lo, hi, label)` parsed into `range_entries` plus `entries`).

### 64-Bit Segments & `MEMORY_LAYOUT` (`R-A2L-036.13`, `R-VH-017`)
- `_a2l_number(word: str) -> Optional[int]`:
  - Matches `[+-]?(0[xX][0-9A-Fa-f]{1,16}|[0-9]{1,20})` (strictly ASCII digits, no underscores, no `0b`/`0o`, no 17+ hex or 21+ decimal digits).
- `extract_memory_segments(sections: list[dict]) -> list[dict]`:
  - Tracks enclosing `MODULE` (`module: str`, `module_index: int`, `-1` when outside any `MODULE`).
  - For `MEMORY_SEGMENT`: accepts `base >= 0`, `size > 0`, `base + size <= 2**64` (`0x10000000000000000`). Scans up to 5 offset numbers immediately after `size`, stopping at the first non-number keyword so `ECU_ADDRESS_EXTENSION <ext>` / `ADDRESS_EXTENSION <ext>` never bleeds into `offset`. Keeps existing keys (`block_name`, `raw_first_line`, `usage`, `kind`, `base`, `size`, `offset`) and adds `module`, `module_index`, `address_extension` (int, default `0`), `start_line`, `source_section="MEMORY_SEGMENT"`.
  - For `MEMORY_LAYOUT`: extracts `prg_type` (e.g., `PRG_CODE`, `PRG_DATA`, `PRG_RESERVED`), `base`, `size` (validated `base >= 0`, `size > 0`, `base + size <= 2**64`), optional `offset` (up to 5 offset ints, stopping before keywords), optional `ECU_ADDRESS_EXTENSION` / `ADDRESS_EXTENSION`, mapping `PRG_CODE`/`PRG_DATA` -> `kind="FLASH"`, `PRG_RESERVED` -> `kind="RAM"`, else `kind=None`, with `block_name=f"{prg_type}_0x{base:X}"` (when base valid, else `prg_type`), `usage=prg_type`, `source_section="MEMORY_LAYOUT"`, `module`, `module_index`, `address_extension`, `start_line`.
- `classify_address(address: Optional[int], segments: list[dict], module_index: Optional[int] = None, address_extension: Optional[int] = None) -> str`:
  - Fixes `VARIABLES` typo: `kind == "RAM" or usage in {"VARIABLE", "VARIABLES", "SERAM", "PRG_RESERVED"}` -> `"ram"`.
  - `kind in {"FLASH", "ROM", "EEPROM", "EPROM"} or usage in {"CODE", "CALIBRATION_VARIABLES", "PRG_CODE", "PRG_DATA"}` -> `"flash"`.
  - When `module_index` is provided, skips segments whose `"module_index"` is present and differs from `module_index` (legacy segments without `"module_index"` remain eligible).
  - When `address_extension` is provided, skips segments whose `"address_extension"` (default `0`) differs from `address_extension`.

### Module Metadata, Alignments, Bit Operations, & ASAM Sizing (`R-VH-015`, `R-VH-016`, `R-VH-017`)
- `extract_module_metadata(sections: list[dict]) -> list[dict]`:
  - Returns one entry per `MODULE` in walk order: `{"module_index": int, "module_name": str, "start_line": Optional[int], "ecu_calibration_offset": int}`.
  - Reads `ECU_CALIBRATION_OFFSET <int>` from `MOD_PAR` child (or direct `MODULE` lines), default `0`.
- `extract_mod_common_alignments(sections: list[dict]) -> dict[str, dict[str, int]]`:
  - Returns `{str(module_index): {directive: value}}` for each `MODULE` with a `MOD_COMMON` child declaring valid positive `ALIGNMENT_*` directives.
- `_parse_bit_operation_block(node: dict) -> str`:
  - Parses inline tokens (`RIGHT_SHIFT`, `LEFT_SHIFT`, `SIGN_EXTEND`) and nested child blocks (`RIGHT_SHIFT`, `LEFT_SHIFT`, `SIGN_EXTEND`), sanitizing echoed tokens (`_echo_word`). Returns `""` when empty.
- `compute_asam_layout_span(section: str, kind: Optional[str], layout_info: Optional[dict], *, datatype: Optional[str] = None, address_type: str = "DIRECT", virtual: bool = False, number_val: Optional[int] = None, matrix_dims: Optional[list[int]] = None, array_size: Optional[int] = None, axis_entries: Optional[list[tuple[str, Optional[int], str]]] = None, axis_pts_lookup: Optional[dict[tuple[int, str], int]] = None, module_index: int = -1, mod_common_alignments: Optional[dict[str, int]] = None, max_pts: Optional[int] = None, record_layout_name: str = "") -> tuple[Optional[int], bool, str]`:
  - Returns `(byte_length, size_unknown, size_reason)`.
  - Virtual objects -> `(None, False, "")`.
  - Symbol-level `ADDRESS_TYPE` in `{"PBYTE": 1, "PWORD": 2, "PLONG": 4, "PLONGLONG": 8}` -> `(ptr_bytes, False, "")`.
  - `MEASUREMENT`: `DATATYPE_SIZES[datatype] * (prod(matrix_dims) or array_size or 1)`, bounded by `2**64`; unknown datatype or invalid/overflowing dims -> `(None, True, reason)`.
  - `CHARACTERISTIC` `ASCII`: positive `number_val` or `prod(matrix_dims)`, else `(None, True, reason)`.
  - `CHARACTERISTIC` (non-ASCII) and `AXIS_PTS`: resolves `layout_info["layout_items"]`, merges `layout_info["alignments"]` over `mod_common_alignments`, sorts stably by `(position, original_index)`, walks every item honoring `RESERVED` (3-token and 4-token), scalar headers, `AXIS_PTS_*` (inline `STD_AXIS` only on `CHARACTERISTIC`; `X` on `AXIS_PTS`), `AXIS_RESCALE_*` (`2 * pairs * elem_size`), `FNC_VALUES`, indirect pointer `AddrType` (`PBYTE`/`PWORD`/`PLONG`/`PLONGLONG`), `FIX_NO_AXIS_PTS_*`, and per-module `axis_pts_lookup[(module_index, ref_name)]` for `COM_AXIS`/`RES_AXIS`. Rejects uncomputable / undefined / empty / overflowing layouts with `(None, True, reason)` — NEVER returns a silent 1-byte fallback.
- `extract_axis_pts(sections: list[dict], record_layouts_by_name: Optional[dict[str, dict]] = None, compu_methods_by_name: Optional[dict[str, dict]] = None, memory_segments: Optional[list[dict]] = None, modules_info: Optional[list[dict]] = None, mod_common_alignments: Optional[dict[str, dict[str, int]]] = None) -> list[dict]`:
  - Extracts every closed `/begin AXIS_PTS` block across all modules, preserving `meta` + body tokens, `ECU_ADDRESS_EXTENSION`, `ECU_CALIBRATION_OFFSET` -> `effective_address`, `BYTE_ORDER`, `ADDRESS_TYPE`, `asam_length`/`size_unknown`/`size_reason`, `memory_region`, `start_line`, `module`, `module_index`.
- `extract_a2l_tags(sections, record_layouts_by_name=None, compu_methods_by_name=None, errors=None, *, axis_pts_list=None, modules_info=None, mod_common_alignments=None, memory_segments=None) -> list[dict]`:
  - Keeps 4-positional-arg backward compatibility AND preserves `extract_a2l_tags` returning ONLY `MEASUREMENT` and `CHARACTERISTIC` tags (never `AXIS_PTS`).
  - Preserves `child["meta"]` inside `AXIS_DESCR` (`_flatten_body_tokens([child.get("meta") or ""] + (child.get("lines") or []))`).
  - Populates additive fields on every tag: `dependent: bool`, `bit_operation: str`, `module: str`, `module_index: int`, `address_extension: int`, `calibration_offset: int`, `effective_address: Optional[int]`, `start_line: Optional[int]`, `address_type: str`, `axis_pts_refs: list[str]`, `asam_byte_order: str`, `asam_length: Optional[int]`, `size_unknown: bool`, `size_reason: str`.
  - Sets `tag["virtual"] = True` for inline `VIRTUAL`, child `/begin VIRTUAL`, or child `/begin VIRTUAL_CHARACTERISTIC`; sets `tag["dependent"] = True` (leaving `virtual=False`) for child `/begin DEPENDENT_CHARACTERISTIC`.
- `extract_declared_spans(sections, record_layouts_by_name=None) -> list[dict]`:
  - Adds `module`, `module_index`, `address_extension`, `start_line` to every `BLOB` and `INSTANCE` span dict (preserving existing `name`, `kind`, `address`, `length` keys).
- `parse_a2l_file(path: Path, progress: Optional[A2LProgress] = None) -> dict`:
  - Keeps all 8 existing keys unchanged (`path`, `sections`, `errors`, `tags`, `declared_spans`, `record_layouts_by_name`, `compu_methods_by_name`, `compu_tabs_by_name`) and adds marshal-safe keys:
    - `"axis_pts"`: `list[dict]`
    - `"axis_pts_by_name"`: `dict[str, dict]`
    - `"memory_segments"`: `list[dict]`
    - `"modules"`: `list[dict]`
    - `"mod_common_alignments"`: `dict[str, dict[str, int]]`
    - `"unresolved_includes"`: `list[dict]`

## 2. `s19_app/tui/a2l_definition.py`

### Virtual, Bit-Operation, & Word-Swapped Guards (`R-VH-015`, `R-A2L-READ.68`)
- `_describe_one` and `_describe_array`:
  - Check virtual status (`bool(tag.get("virtual"))` or section child named `"VIRTUAL"` or `"VIRTUAL_CHARACTERISTIC"`): if `True`, set `Refusal("A2L-DEF-VIRTUAL", f"{name_echo}: virtual object has no direct ECU memory bytes")`.
  - Check `BIT_OPERATION` (`tag.get("bit_operation")` or section child named `"BIT_OPERATION"`): if present (and no prior refusal), set `Refusal("A2L-DEF-BITOP", f"{name_echo}: BIT_OPERATION is not supported for direct read/write")`.
  - Check word-swapped byte order (`byte_order in ("msb_first_msw_last", "msb_last_msw_first")`): if so (and no prior refusal), set `Refusal("A2L-DEF-BYTEORDER", f"{name_echo}: byte order {byte_order.upper()} is not supported for direct read/write")`.
- `_selected_bits(address: int, byte_length: int, byte_order: str, bit_mask: Optional[int]) -> dict[int, int]`:
  - Handles `"big"`, `"little"`, `"msb_first_msw_last"` (`mem_off = 0 if byte_length == 1 else (v ^ 1)`), and `"msb_last_msw_first"` (`mem_off = 0 if byte_length == 1 else ((byte_length - 1 - v) ^ 1)`), falling back safely to full unmasked span `{address + i: 0xFF for i in range(byte_length)}` on odd multi-byte word-swapped length or unrecognized byte order.

### Scoped Occupancy Index (`R-VH-015`, preserving `R-A2L-DEF.138` & 5-arg `_shared_with`)
- `_DescribeMaps`: adds `entry_scopes: dict[int, tuple[int, int]] = field(default_factory=dict)` (only populated for entries where `(module_index, address_extension) != (0, 0)` so single-module zero-extension files like 220k-tag `case_06` pay zero overhead!) and `module_counter: int = -1`.
- `_walk_nodes`, `_walk_object_node`, `_walk_declared_span`, `_walk_axis_pts_node`:
  - Track enclosing `module_index` (`0, 1, ...` per `MODULE`, `-1` outside any `MODULE`, normalized to `0` when single/unscoped legacy).
  - Exclude virtual `MEASUREMENT`/`CHARACTERISTIC` tags (`tag.get("virtual")` or child `VIRTUAL`/`VIRTUAL_CHARACTERISTIC`) from `walked.span_entries`.
  - Record `walked.entry_scopes[position] = (mod_idx, addr_ext)` whenever `mod_idx != 0 or addr_ext != 0`.
- `_shared_with(definition: Definition, index: _OccupancyIndex, own_position: Optional[int], mask_of: Callable[[str], Optional[int]], materialize: Callable[[tuple], tuple], entry_scopes: Optional[Mapping[int, tuple[int, int]]] = None, own_scope: Optional[tuple[int, int]] = None) -> Optional[str]`:
  - Preserves exact 5-positional-arg call signature (`tests/test_alp_a2l_occupancy_perf.py:557`).
  - When `own_scope is not None` and `entry_scopes` is non-empty, skips any candidate `entry` whose `entry_scopes.get(entry[0], (0, 0)) != own_scope`.
  - Keeps `R-A2L-DEF.138` (`0x0 included` within the same `(module_index, address_extension)` for non-virtual symbols).
- `describe_definitions`, `build_describe_context`, `describe_in_context`:
  - Store frozen `MappingProxyType(walked.entry_scopes)` in `DescribeContext._maps["entry_scopes"]` (keeping `DescribeContext` dataclass fields unchanged!) and pass `entry_scopes` and `own_scope` into `_shared_with` (skipping `_shared_with` entirely when `definition.refusal` is `A2L-DEF-VIRTUAL`).
