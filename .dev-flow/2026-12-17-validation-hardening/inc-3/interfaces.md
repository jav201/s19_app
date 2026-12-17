# Interfaces, s19_app validation hardening, increment 3

All newly introduced stored keys in the `parse_a2l_file(...)` payload MUST satisfy the `a2l_cache_codec.py` and `test_p279_i3_parse_cache.py` invariants:
1. Only marshal-safe primitives (`dict` with `str` keys, `list`, `tuple`, `str`, `bytes`, `int`, `float`, `bool`, `None`).
2. Strict tree invariant across stored keys (zero shared container object ids between `axis_pts` and `axis_pts_by_name`, zero shared `section["lines"]` references inside stored keys, fresh `[]` per tag for `axis_pts_refs`).
3. Key order invariant (`test_p279_i3_cache_load.py`): place all 6 new stored keys **between `"declared_spans"` and `"record_layouts_by_name"`** so `list(payload)[-3:] == ["record_layouts_by_name", "compu_methods_by_name", "compu_tabs_by_name"]` matches cache-hit reconstruction identically.
4. Derived-map `lines` identity (`test_p279_i3_cache_load.py::_assert_maps_share_lines`): in `extract_record_layouts` and `extract_compu_tables`, store `"lines": section.get("lines") or []` (the original section list object) and use `[rest] + lines` only transiently during parsing.

## 1. `s19_app/tui/a2l.py`

### Constants & Byte Orders (`R-A2L-READ.68`)
- `BYTE_ORDER_TOKENS`: `frozenset({"MSB_FIRST", "MSB_LAST", "BIG_ENDIAN", "LITTLE_ENDIAN", "MSB_FIRST_MSW_LAST", "MSB_LAST_MSW_FIRST"})`
- `_RESERVED_DATASIZE_SIZES`: separate table keeping `DATATYPE_SIZES` and `_DATATYPE_ALIGNMENT_DIRECTIVE` exact key-set parity (`TC-143`): maps `BYTE`->1, `WORD`->2, `LONG`->4, `LONGLONG`->8, `INT64`->8, `UINT64`->8 plus all `DATATYPE_SIZES` entries; paired with `_RESERVED_ALIGNMENT_DIRECTIVE` (`LONGLONG`/`INT64`/`UINT64` -> `"ALIGNMENT_INT64"`, etc.).
- `_PTR_ADDR_TYPE_BYTES`: `{"PBYTE": 1, "PWORD": 2, "PLONG": 4, "PLONGLONG": 8}` paired with `_PTR_ADDR_TYPE_ALIGNMENT = {"PBYTE": "ALIGNMENT_BYTE", "PWORD": "ALIGNMENT_WORD", "PLONG": "ALIGNMENT_LONG", "PLONGLONG": "ALIGNMENT_INT64"}`.
- `_normalize_byte_order(token: Optional[str]) -> Optional[str]`:
  - `"MSB_FIRST"`, `"BIG_ENDIAN"` -> `"big"`
  - `"MSB_LAST"`, `"LITTLE_ENDIAN"` -> `"little"`
  - `"MSB_FIRST_MSW_LAST"` -> `"msb_first_msw_last"`
  - `"MSB_LAST_MSW_FIRST"` -> `"msb_last_msw_first"`
  - anything else -> `None`
- Canonical `tag["asam_byte_order"]`:
  - `"big"` -> `"MSB_FIRST"`, `"little"` -> `"MSB_LAST"`, `"msb_first_msw_last"` -> `"MSB_FIRST_MSW_LAST"`, `"msb_last_msw_first"` -> `"MSB_LAST_MSW_FIRST"`, undeclared (`None`) -> `""`.
- `_decode_scalar(raw: bytes, decode_type: str, decode_endian: str) -> Any`:
  - Rejects any `decode_endian not in ("big", "little")` by returning `None`.
- `_decode_raw_value(raw_bytes: bytes, decode_type: str, element_count: int = 1, decode_endian: str = "little") -> tuple[Any, Optional[str]]`:
  - When `decode_endian not in ("big", "little")`, returns `(None, f"Unsupported byte order: {_echo_word(str(decode_endian))}")`.
- `_encode_curve_record_bytes(tag, physical_values, compu_methods_by_name, compu_tabs_by_name, record_layouts_by_name) -> tuple[Optional[bytes], Optional[str], list[str]]`:
  - Checks `endian = str(tag.get("effective_byte_order") or "little")`; when `endian not in ("big", "little")`, returns `(None, f"Unsupported byte order: {_echo_word(endian)}", [])`.
- `encode_physical_to_raw_bytes(tag, physical_value, compu_methods_by_name, compu_tabs_by_name, record_layouts_by_name) -> tuple[Optional[bytes], Optional[str], list[str]]`:
  - Always preserves 3-tuple return arity; when `effective_byte_order not in ("big", "little")`, returns `(None, f"Unsupported byte order: {_echo_word(endian)}", [])`.

### Section Tree & Unresolved Includes (`R-VH-017`)
- `_build_section_tree_into(path: Path, progress: Optional[A2LProgress], errors: _CappedErrors, unresolved_includes: Optional[list[dict]] = None) -> list[dict]`:
  - Optional `unresolved_includes` sink (default `None` preserves existing 3-arg callers).
  - During lexing, records `(pending_include_line, _echo_word(_unquote(word)), enclosing_module_node)` up to a cap of 1000 entries.
  - On early refusal (nesting > 32 or NUL refusal), clears `unresolved_includes` (`unresolved_includes.clear()`).
  - After `_apply_named_kind_meta(sections)` runs, resolves each recorded `enclosing_module_node`'s name (handling multi-line `/begin MODULE\nEngine ""` headers!), sanitizing `module` with `_echo_word(...)` (or `""` if outside any `MODULE`), and appends `{"line": int, "target": str, "module": str}` to `unresolved_includes`.

### Child `meta` Preservation & Table Extraction (`R-VH-014`, `R-VH-016`)
- `_parse_record_layout_items(lines: list[str]) -> dict`:
  - Parses all lines as a quote-aware token stream (supporting single-line multi-directive layouts!) into a marshal-safe dict:
    - `"layout_items"`: pre-sorted `list[dict]` stably ordered by `(position, original_index)`, each `{"position": int, "keyword": str, "datatype": str, "addr_type": str, "count": int, "max_pairs": Optional[int]}`
    - `"alignments"`: `dict[str, int]` (validated via `_a2l_number`, strictly `1 <= value <= 65536`; malformed or out-of-range sets `"invalid_alignment": True`)
    - `"fix_no_axis_pts"`: `dict[str, int]` mapping axis suffix (`"X"`, `"Y"`, `"Z"`, `"4"`, `"5"`) -> positive int (`1 <= count <= 2**64`)
    - `"invalid_alignment"`: `bool`
    - `"has_unmodeled"`: `bool`
  - Fail-closed guards setting `has_unmodeled = True`:
    - Any component `Position` that is non-int or `<= 0` (parsed via `_a2l_number`), or duplicate `Position` across two items.
    - Any `RESERVED` with unknown datasize, or 4th token (when not a known layout keyword) that is not a positive integer `1 <= count <= 2**64`.
    - Any `AXIS_RESCALE_*` with missing or non-positive `MaxNoOfRescalePairs` (`<= 0` or non-int).
    - Any unknown/unmodeled directive token.
  - Supported directives:
    - `FNC_VALUES <pos> <datatype> [<IndexMode>] [<AddrType>]`
    - `AXIS_PTS_{X,Y,Z,4,5} <pos> <datatype> [<IndexIncr>] [<AddrType>]`
    - `AXIS_RESCALE_{X,Y,Z,4,5} <pos> <datatype> <MaxNoOfRescalePairs> [<IndexIncr>] [<AddrType>]`
    - Scalar headers (`count=1`): `NO_AXIS_PTS_{X,Y,Z,4,5}`, `NO_RESCALE_{X,Y,Z,4,5}`, `SRC_ADDR_{X,Y,Z,4,5}`, `OFFSET_{X,Y,Z,4,5}`, `SHIFT_OP_{X,Y,Z,4,5}`, `DIST_OP_{X,Y,Z,4,5}`, `RIP_ADDR_{W,X,Y,Z,4,5}`, `IDENTIFICATION`
    - `RESERVED <pos> <datasize>` (3-token ASAM standard, `count=1`) and `RESERVED <pos> <datatype> <IndexCount>` (4-token extension)
    - `FIX_NO_AXIS_PTS_{X,Y,Z,4,5} <count>` (zero-byte count directive)
    - `ALIGNMENT_{BYTE,WORD,LONG,INT64,FLOAT16_IEEE,FLOAT32_IEEE,FLOAT64_IEEE} <N>`
    - Zero-byte flags skipped cleanly: `STATIC_RECORD_LAYOUT`, `STATIC_ADDRESS_OFFSETS`, `BYTE_ORDER <bo>`, standalone `DIRECT`
- `extract_record_layouts(sections: list[dict]) -> dict[str, dict]`:
  - Reads `section["meta"]`, parses `layout_name, rest = _parse_first_field(meta)`.
  - Keeps `"lines": section.get("lines") or []` (exact original reference for `_assert_maps_share_lines`).
  - Builds transient `effective_lines = ([rest] if rest.strip() else []) + list(section.get("lines") or [])` solely for computing `tokens`, `byte_order`, and `_parse_record_layout_items(effective_lines)`.
  - Preserves existing keys `name`, `tokens`, `lines`, `byte_order` and adds `layout_items`, `alignments`, `fix_no_axis_pts`, `invalid_alignment`, `has_unmodeled`, `module`, `module_index`.
- `extract_compu_tables(sections: list[dict]) -> dict[str, dict]`:
  - Extracts `COMPU_TAB`, `COMPU_VTAB`, and `COMPU_VTAB_RANGE`.
  - Keeps `"lines": section.get("lines") or []` (exact original reference for `_assert_maps_share_lines`).
  - Parses `table_name, rest = _parse_first_field(meta)`; strips a 2nd `meta` field as `long_identifier` **only when `rest.lstrip().startswith('"')`** (so unquoted tokens like `/begin COMPU_TAB TAB_A TAB_NOINTP 0 10` are preserved!).
  - Tokenizes `[rest] + lines` as a quote-aware token stream: reads optional conversion keyword (`TAB_INTP`, `TAB_NOINTP`, `TAB_VERB`), optional pair-count integer (never loops `range(declared_count)`), skips `DEFAULT_VALUE <val>` / `DEFAULT_VALUE_NUMERIC <val>`, and reads actual `(x, y)` pairs (for `COMPU_TAB`/`COMPU_VTAB`) or `(lo, hi, label)` triples (for `COMPU_VTAB_RANGE`).
  - For `COMPU_VTAB_RANGE`: sets `kind = "TAB_VERB"`, `range_entries = sorted((lo, hi, label)...)`, and `entries = sorted((lo, label)...)` (strictly 2-tuples so every existing unpacker works without `ValueError`).

### 64-Bit Segments & `MEMORY_LAYOUT` (`R-A2L-036.13`, `R-VH-017`)
- `_a2l_number(word: str) -> Optional[int]`:
  - Matches `[+-]?(0[xX][0-9A-Fa-f]{1,16}|[0-9]{1,20})` (strictly ASCII digits, no underscores, no `0b`/`0o`, no 17+ hex or 21+ decimal digits).
- `extract_memory_segments(sections: list[dict]) -> list[dict]`:
  - Tracks enclosing `MODULE` (`module: str`, `module_index: int`, `-1` outside any `MODULE`).
  - For `MEMORY_SEGMENT`: accepts `base >= 0`, `size > 0`, `base + size <= 2**64` (`0x10000000000000000`). Scans up to 5 offset numbers immediately after `size`, stopping at the first non-number keyword so `ECU_ADDRESS_EXTENSION <ext>` / `ADDRESS_EXTENSION <ext>` never leaks into `offset` (`offset` keeps the first valid offset number after `size`, preserving existing `-1` test pins). Keeps `block_name`, `raw_first_line`, `usage`, `kind`, `base`, `size`, `offset` and adds `module`, `module_index`, `address_extension` (int, default `0`), `start_line`, `source_section="MEMORY_SEGMENT"`.
  - For `MEMORY_LAYOUT`: if empty, emits `{"block_name": None, "raw_first_line": "", "usage": None, "kind": None, "base": None, "size": None, "offset": None, "module": ..., "module_index": ..., "address_extension": 0, "start_line": ..., "source_section": "MEMORY_LAYOUT"}` without raising. Otherwise extracts `prg_type`, `base`, `size` (`base >= 0`, `size > 0`, `base + size <= 2**64`), optional `offset` (stopping before keywords), optional `ECU_ADDRESS_EXTENSION` / `ADDRESS_EXTENSION`, mapping `PRG_CODE`/`PRG_DATA` -> `kind="FLASH"`, `PRG_RESERVED` -> `kind="RAM"`, else `kind=None`, with `block_name=f"{prg_type}_0x{base:X}"` when valid else `prg_type`, `usage=prg_type`, `source_section="MEMORY_LAYOUT"`.
- `classify_address(address: Optional[int], segments: list[dict], module_index: Optional[int] = None, address_extension: Optional[int] = None) -> str`:
  - `kind == "RAM" or usage in {"VARIABLE", "VARIABLES", "SERAM", "PRG_RESERVED"}` -> `"ram"`.
  - `kind in {"FLASH", "ROM", "EEPROM", "EPROM"} or usage in {"CODE", "CALIBRATION_VARIABLES", "PRG_CODE", "PRG_DATA"}` -> `"flash"`.
  - When `module_index is not None`, skips segments carrying a different `"module_index"` (legacy unscoped segment dicts without `"module_index"` remain eligible).
  - When `address_extension is not None`, skips segments whose `"address_extension"` (default `0`) differs from `address_extension`.

### Module Metadata, Alignments, Bit Operations, & ASAM Sizing (`R-VH-015`, `R-VH-016`, `R-VH-017`)
- `extract_module_metadata(sections: list[dict]) -> list[dict]`:
  - Walks only `PROJECT`/`MODULE` top-level hierarchy (never descends into `MEASUREMENT`/`CHARACTERISTIC`/`IF_DATA` -> O(#modules) on 220k-tag `case_06`).
  - Returns one dict per `MODULE`: `{"module_index": int, "module_name": str, "start_line": Optional[int], "ecu_calibration_offset": int}`.
  - Reads `ECU_CALIBRATION_OFFSET <signed_int>` via `_a2l_number` from `MOD_PAR` child (or direct `MODULE` lines), default `0`.
- `extract_mod_common_alignments(sections: list[dict]) -> dict[str, dict[str, int]]`:
  - Walks only `PROJECT`/`MODULE`/`MOD_COMMON` hierarchy (O(#modules)).
  - Parses `ALIGNMENT_*` values via `_a2l_number` requiring `1 <= value <= 65536`; returns `{str(module_index): {directive: value}}`.
- `_parse_bit_operation_block(node: dict) -> str`:
  - Parses inline tokens and nested child blocks (`RIGHT_SHIFT`, `LEFT_SHIFT`, `SIGN_EXTEND`), sanitizing every token with `_echo_word`, capping at 32 operations and 256 characters. Returns `""` when empty.
- `compute_asam_layout_span(section: str, kind: Optional[str], layout_info: Optional[dict], *, datatype: Optional[str] = None, address_type: str = "DIRECT", virtual: bool = False, number_val: Optional[int] = None, matrix_dims: Optional[list[int]] = None, array_size: Optional[int] = None, axis_entries: Optional[list[tuple[str, Optional[int], str]]] = None, axis_pts_lookup: Optional[dict[tuple[int, str], int]] = None, module_index: int = -1, mod_common_alignments: Optional[dict[str, int]] = None, max_pts: Optional[int] = None, record_layout_name: str = "") -> tuple[Optional[int], bool, str]`:
  - Returns `(byte_length, size_unknown, size_reason)` with every interpolated name/token wrapped in `_echo_word(...)` and every arithmetic path bounded by `<= 2**64` (`MAX_ASAM_SPAN = 2**64`).
  - Virtual objects -> `(None, False, "")`.
  - Symbol-level `ADDRESS_TYPE` in `_PTR_ADDR_TYPE_BYTES` -> `(ptr_bytes, False, "")`.
  - `MEASUREMENT`: `DATATYPE_SIZES[datatype] * (prod(matrix_dims) or array_size or 1)` (fast-path scalar lookup without list allocations); unknown datatype, non-positive dims, or overflow > `2**64` -> `(None, True, reason)`.
  - `CHARACTERISTIC` `ASCII`: positive `number_val` or `prod(matrix_dims)` bounded `<= 2**64`, else `(None, True, reason)`.
  - `CHARACTERISTIC` (non-ASCII) and `AXIS_PTS`: uses pre-sorted `layout_info["layout_items"]` (if caller supplies an unsorted list, sorts stably by `(position, idx)`), rejects `layout_info is None`, `invalid_alignment`, `has_unmodeled`, empty items, or conflicting `VAL_BLK` `NUMBER` vs `MATRIX_DIM` with `(None, True, reason)`. Merges `layout_info["alignments"]` over `mod_common_alignments`. Handles `RESERVED` (3-token & 4-token via `_RESERVED_DATASIZE_SIZES`/`_RESERVED_ALIGNMENT_DIRECTIVE`), scalar headers, `AXIS_PTS_*` (inline `STD_AXIS` only on `CHARACTERISTIC`; `X` on `AXIS_PTS`), `AXIS_RESCALE_*` (`2 * pairs * elem_size`), `FNC_VALUES` (honoring `VAL_BLK`, `VALUE`, `CURVE`/`MAP`/`CUBOID`/`CUBE_4`/`CUBE_5`, `FIX_NO_AXIS_PTS_*`, `COM_AXIS`/`RES_AXIS` `axis_pts_lookup[(module_index, ref)]`, `FIX_AXIS`/`CURVE_AXIS`), and indirect pointer `AddrType` (`PBYTE`..`PLONGLONG` aligned via `_PTR_ADDR_TYPE_ALIGNMENT`). Never defaults to 1 byte.
- `extract_axis_pts(sections, record_layouts_by_name=None, compu_methods_by_name=None, memory_segments=None, modules_info=None, mod_common_alignments=None, *, scoped_record_layouts=None) -> list[dict]`:
  - Extracts every closed `/begin AXIS_PTS` block across modules with `meta` preservation, per-module `RECORD_LAYOUT` lookup (`(module_index, name)` falling back to `record_layouts_by_name`), `ECU_ADDRESS_EXTENSION`, `ECU_CALIBRATION_OFFSET` -> `effective_address` (`None` if outside `[0, 2**64 - 1]`), `BYTE_ORDER`, `ADDRESS_TYPE`, `asam_length`/`size_unknown`/`size_reason`, `memory_region` (classified on `effective_address` when valid else `address`), `start_line`, `module`, `module_index`.
- `extract_a2l_tags(sections, record_layouts_by_name=None, compu_methods_by_name=None, errors=None, *, axis_pts_list=None, modules_info=None, mod_common_alignments=None, memory_segments=None, scoped_record_layouts=None) -> list[dict]`:
  - Keeps 4-positional-arg backward compatibility and returns ONLY `MEASUREMENT` and `CHARACTERISTIC` tags (never `AXIS_PTS`).
  - Uses per-module `(module_index, layout_name)` lookup for `RECORD_LAYOUT` and `layout_sources` (falling back to global `record_layouts_by_name`).
  - Preserves `child["meta"]` inside `AXIS_DESCR` (`_flatten_body_tokens([child.get("meta") or ""] + (child.get("lines") or []))`).
  - Populates additive marshal-safe fields on every tag: `dependent: bool`, `bit_operation: str`, `module: str`, `module_index: int`, `address_extension: int`, `calibration_offset: int` (`0` for `MEASUREMENT`, module offset for `CHARACTERISTIC`), `effective_address: Optional[int]` (`address` for `MEASUREMENT`; `address + offset` if in `[0, 2**64 - 1]` else `None` for `CHARACTERISTIC`), `start_line: Optional[int]`, `address_type: str`, `axis_pts_refs: list[str]` (fresh list per tag), `asam_byte_order: str`, `asam_length: Optional[int]`, `size_unknown: bool`, `size_reason: str`.
  - Sets `tag["virtual"] = True` for inline `VIRTUAL`, child `/begin VIRTUAL`, or child `/begin VIRTUAL_CHARACTERISTIC`; sets `tag["dependent"] = True` (leaving `virtual=False`) for child `/begin DEPENDENT_CHARACTERISTIC`.
  - Classifies `tag["memory_region"]` via `classify_address(eff_or_raw_addr, memory_segments, module_index=mod_idx, address_extension=addr_ext)`.
- `extract_declared_spans(sections, record_layouts_by_name=None, *, include_metadata: bool = False) -> list[dict]`:
  - Default `include_metadata=False` returns the exact 4-key dict `{"name", "kind", "address", "length"}` (preserving `test_b103_a2l_reader.py` & `test_b103_a2l_reader_e5.py`).
  - When `include_metadata=True`, attaches `module`, `module_index`, `address_extension` (scanning full `BLOB`/`INSTANCE` body for `ECU_ADDRESS_EXTENSION`), and `start_line`.
- `parse_a2l_file(path: Path, progress: Optional[A2LProgress] = None) -> dict`:
  - Returns keys in exact order:
    `path`, `sections`, `errors`, `tags`, `declared_spans`, `axis_pts`, `axis_pts_by_name`, `memory_segments`, `modules`, `mod_common_alignments`, `unresolved_includes`, `record_layouts_by_name`, `compu_methods_by_name`, `compu_tabs_by_name`.
  - `axis_pts_by_name` stores independent shallow/list copies of entries from `axis_pts` (strict tree invariant, zero shared container ids).

## 2. `s19_app/tui/a2l_definition.py`

### Virtual, Bit-Operation, & Word-Swapped Guards (`R-VH-015`, `R-A2L-READ.68`)
- `_describe_one` (refusal ordering preserving `FormatFields` parity `test_r_a2l_def_174_formats_equal_bulk`):
  - Computes `kind`, `datatype`, `unit`, `limits`, etc. normally (never early-returns `_empty_definition`).
  - Refusal ladder:
    1. Virtual (`bool(tag.get("virtual"))` or section child `"VIRTUAL"` / `"VIRTUAL_CHARACTERISTIC"`): `Refusal("A2L-DEF-VIRTUAL", f"{name_echo}: virtual object has no direct ECU memory bytes")`.
    2. Existing kind / matrix / address / datatype / length / conversion refusals.
    3. `BIT_OPERATION` (`tag.get("bit_operation")` or section child `"BIT_OPERATION"`): `Refusal("A2L-DEF-BITOP", f"{name_echo}: BIT_OPERATION is not supported for direct read/write")`.
    4. Word-swapped byte order (`byte_order in ("msb_first_msw_last", "msb_last_msw_first")`): `Refusal("A2L-DEF-BYTEORDER", f"{name_echo}: byte order {byte_order.upper()} is not supported for direct read/write")`.
    5. Existing `A2L-DEF-MASK` checks.
- `_describe_array`:
  - Checks `A2L-DEF-VIRTUAL`, `A2L-DEF-BITOP`, and `A2L-DEF-BYTEORDER` (for both `base.byte_order` AND any resolved `axis.byte_order in ("msb_first_msw_last", "msb_last_msw_first")`).
- `_read_stored_value` and `_decode_binary16`:
  - Defense-in-depth guard: reject `byte_order not in ("big", "little")` cleanly without raising `ValueError`.
- `_selected_bits(address: int, byte_length: int, byte_order: str, bit_mask: Optional[int]) -> dict[int, int]`:
  - If `byte_length <= 0`: return `{}`.
  - Fail-closed full span `{address + i: 0xFF for i in range(min(byte_length, MAX_A2L_DECODE_BYTES))}` whenever:
    - `bit_mask is None` or `isinstance(bit_mask, bool)` or `bit_mask <= 0`
    - `byte_length > 8` or `bit_mask.bit_length() > 8 * byte_length`
    - `byte_order not in ("big", "little", "msb_first_msw_last", "msb_last_msw_first")`
    - `byte_order in ("msb_first_msw_last", "msb_last_msw_first")` and `byte_length > 1 and byte_length % 2 != 0`
  - Otherwise maps each non-zero byte `v` of `bit_mask` to:
    - `"little"`: `address + v`
    - `"big"`: `address + (byte_length - 1 - v)`
    - `"msb_first_msw_last"`: `address + (0 if byte_length == 1 else (v ^ 1))`
    - `"msb_last_msw_first"`: `address + (0 if byte_length == 1 else ((byte_length - 1 - v) ^ 1))`

### Scoped Occupancy Index (`R-VH-015`, preserving `R-A2L-DEF.138`, 5-arg `_shared_with`, & `traced_shared`)
- `_DescribeMaps`: adds `entry_scopes: dict[int, tuple[int, int]] = field(default_factory=dict)` (only populated for entries where `(module_index, address_extension) != (0, 0)`) and `module_counter: int = -1`.
- `_walk_nodes`, `_walk_object_node`, `_walk_declared_span`, `_walk_axis_pts_node`:
  - Assign deterministic 0-based `module_index` per `MODULE` subtree (`0` default for unscoped legacy sections).
  - Exclude virtual `MEASUREMENT`/`CHARACTERISTIC` tags (`tag.get("virtual")` or child `VIRTUAL`/`VIRTUAL_CHARACTERISTIC`) from `walked.span_entries`.
  - Extract `ECU_ADDRESS_EXTENSION` directly from `node` for `BLOB`/`INSTANCE`/`AXIS_PTS` and from `tag.get("address_extension", 0)` (falling back to `node`) for `MEASUREMENT`/`CHARACTERISTIC`.
  - Record `walked.entry_scopes[position] = (mod_idx, addr_ext)` whenever `mod_idx != 0 or addr_ext != 0`.
- `_shared_with(definition: Definition, index: _OccupancyIndex, own_position: Optional[int], mask_of: Callable[[str], Optional[int]], materialize: Callable[[tuple], tuple], *, entry_scopes: Optional[Mapping[int, tuple[int, int]]] = None, own_scope: Optional[tuple[int, int]] = None) -> Optional[str]`:
  - `entry_scopes` and `own_scope` are **keyword-only** (preserving `args[-1] == materialize` for `test_alp_a2l_occupancy.py::traced_shared` and 5-arg callers).
  - When `own_scope is not None` and `entry_scopes`: checks `entry_scopes.get(entry[0], (0, 0)) != own_scope` **before** calling `materialize(entry)`!
  - Preserves `R-A2L-DEF.138` (`0x0 included` within the same `(module_index, address_extension)`).
- `describe_definitions`, `build_describe_context`, `describe_in_context`:
  - `build_describe_context` stores `MappingProxyType(walked.entry_scopes)` in `context._maps["entry_scopes"]` and does **not** pass `walked.entry_scopes` to `release_in_slices`.
  - `describe_definitions` passes `walked.entry_scopes` to `release_in_slices` alongside all 10 existing released locals.
  - Both skip `_shared_with` when `definition.refusal` has code `"A2L-DEF-VIRTUAL"`, and pass `entry_scopes=...`, `own_scope=...` by keyword only when `entry_scopes` is non-empty.
