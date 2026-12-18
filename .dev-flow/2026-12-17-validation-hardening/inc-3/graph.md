# s19_app validation hardening — increment 3 graph

## Nodes

_normalize_byte_order
req: R-A2L-READ.68
in: Optional[str] token
out: Optional[str] normalized
func: maps all six ASAP2 1.7 byte-order tokens case-insensitively to canonical internal names and returns None for unknown words
examples: (T-1) `'MSB_FIRST_MSW_LAST'` -> `'msb_first_msw_last'`; (T-2) `'MSB_LAST_MSW_FIRST'` -> `'msb_last_msw_first'`; (T-3) `'MIDDLE_ENDIAN'` -> `None`
module: s19_app/tui/a2l.py

_build_section_tree_into
req: R-VH-017
in: Path path, Optional[A2LProgress] progress, _CappedErrors errors, Optional[list] unresolved_includes=None
out: list sections
func: builds section tree from A2L file while recording bounded unresolved /include entries with line number, sanitized target, and enclosing module name
examples: (T-4) A2L with `/include "cal.a2l"` inside `MODULE M1` -> `unresolved_includes` records `[{'line': 4, 'target': 'cal.a2l', 'module': 'M1'}]` and errors includes `not read`
module: s19_app/tui/a2l.py

_parse_record_layout_items
req: R-VH-014, R-VH-016
in: list lines
out: dict parsed
func: parses ASAM RECORD_LAYOUT lines into Position-indexed layout items, ALIGNMENT overrides, and FIX_NO_AXIS_PTS counts supporting 3-token RESERVED and indirect P* address types
examples: (T-5) `['FNC_VALUES 2 UWORD ROW_DIR PLONG', 'RESERVED 1 BYTE']` -> items sorted metadata with position 2 addr_type PLONG and position 1 RESERVED BYTE count 1
module: s19_app/tui/a2l.py

extract_record_layouts
req: R-VH-014, R-VH-016
in: list sections
out: dict layouts
func: extracts RECORD_LAYOUT sections preserving trailing /begin meta tokens without mutating section lines and attaches parsed ASAM layout items and alignments
examples: (T-6) `/begin RECORD_LAYOUT RL1 FNC_VALUES 1 UWORD ROW_DIR DIRECT` with empty body -> `RL1['layout_items']` has FNC_VALUES UWORD and `section['lines']` stays empty
module: s19_app/tui/a2l.py

extract_compu_tables
req: R-VH-014
in: list sections
out: dict tables
func: extracts COMPU_TAB, COMPU_VTAB, and COMPU_VTAB_RANGE tables preserving inline /begin meta tokens after name and long identifier
examples: (T-7) `/begin COMPU_VTAB VT "" TAB_VERB 2 0 "OFF" 1 "ON"` -> `VT['kind'] == 'TAB_VERB'` and `VT['entries'] == [(0.0, 'OFF'), (1.0, 'ON')]`; (T-8) `COMPU_VTAB_RANGE VR` -> present in returned dict with `range_entries`
module: s19_app/tui/a2l.py

_a2l_number
req: R-A2L-036.13
in: str word
out: Optional[int] value
func: parses strict ASCII integers up to 16 hex digits or 20 decimal digits with optional sign and rejects underscores, non-ASCII digits, or longer digit runs
examples: (T-9) `'0xFFFFFFFFFFFFF000'` -> `0xFFFFFFFFFFFFF000`; (T-10) `'0x1234567890ABCDEF0'` (17 hex digits) -> `None`
module: s19_app/tui/a2l.py

extract_memory_segments
req: R-A2L-036.13, R-VH-017
in: list sections
out: list segments
func: extracts 64-bit MEMORY_SEGMENT and MEMORY_LAYOUT blocks with base+size <= 2^64, module scope, address_extension isolated from offsets, and source_section
examples: (T-11) `MEMORY_SEGMENT S64 "" DATA FLASH INTERN 0xFFFFFFFFFFFFF000 0x1000` -> base `0xFFFFFFFFFFFFF000`, size `0x1000`; (T-12) `MEMORY_LAYOUT PRG_DATA 0x800000 0x2000 0 0 0 0 0` -> kind `'FLASH'`, source_section `'MEMORY_LAYOUT'`
module: s19_app/tui/a2l.py

classify_address
req: R-VH-017
in: Optional[int] address, list segments, Optional[int] module_index=None, Optional[int] address_extension=None
out: str region
func: classifies an ECU address as flash, ram, or unknown honoring VARIABLES/SERAM/PRG_RESERVED as ram, FLASH/ROM/EEPROM/EPROM/PRG_DATA as flash, and optional module and extension filters
examples: (T-13) segment with usage `'VARIABLES'` and kind `None` at 0x2000 -> `'ram'`; (T-14) segment in module 1 vs query module 0 -> `'unknown'`
module: s19_app/tui/a2l.py

extract_module_metadata
req: R-VH-017
in: list sections
out: list modules
func: extracts per-MODULE metadata including 0-based module_index, module_name, start_line, and ECU_CALIBRATION_OFFSET from MOD_PAR or MODULE lines
examples: (T-15) `MODULE ECU_A` containing `MOD_PAR` with `ECU_CALIBRATION_OFFSET 0x100` -> `[{'module_index': 0, 'module_name': 'ECU_A', 'start_line': 2, 'ecu_calibration_offset': 256}]`
module: s19_app/tui/a2l.py

extract_mod_common_alignments
req: R-VH-016, R-VH-017
in: list sections
out: dict alignments_by_module
func: extracts per-MODULE MOD_COMMON ALIGNMENT_* defaults keyed by stringified module index for marshal-safe cache persistence
examples: (T-16) `MODULE M0` with `MOD_COMMON` `ALIGNMENT_WORD 2` -> `{'0': {'ALIGNMENT_WORD': 2}}`
module: s19_app/tui/a2l.py

_parse_bit_operation_block
req: R-VH-015
in: dict node
out: str summary
func: parses inline and nested RIGHT_SHIFT, LEFT_SHIFT, and SIGN_EXTEND directives inside a BIT_OPERATION child block into a sanitized summary string
examples: (T-17) `BIT_OPERATION` with child `RIGHT_SHIFT 2` and `SIGN_EXTEND` -> `'RIGHT_SHIFT 2 SIGN_EXTEND'`
module: s19_app/tui/a2l.py

compute_asam_layout_span
req: R-VH-016
in: str section, Optional[str] kind, Optional[dict] layout_info, Optional[str] datatype=None, str address_type='DIRECT', bool virtual=False, Optional[int] number_val=None, Optional[list] matrix_dims=None, Optional[int] array_size=None, Optional[list] axis_entries=None, Optional[dict] axis_pts_lookup=None, int module_index=-1, Optional[dict] mod_common_alignments=None, Optional[int] max_pts=None, str record_layout_name=''
out: tuple span_result
func: computes spec-faithful ASAM byte length sorting layout items by Position, applying MOD_COMMON and layout alignments, resolving COM_AXIS AXIS_PTS_REF, indirect pointers, 3-token RESERVED, and flagging unknown sizes explicitly without 1-byte fallback
examples: (T-18) out-of-order positions `[FNC_VALUES 2 ULONG, NO_AXIS_PTS_X 1 UBYTE]` with `MOD_COMMON ALIGNMENT_LONG 4` -> `(8, False, '')`; (T-19) undefined layout `RL_MISSING` -> `(None, True, "CHARACTERISTIC references undefined RECORD_LAYOUT 'RL_MISSING'; byte length cannot be computed.")`; (T-20) `virtual=True` -> `(None, False, '')`
module: s19_app/tui/a2l.py

extract_axis_pts
req: R-VH-014, R-VH-016, R-VH-017
in: list sections, Optional[dict] record_layouts_by_name=None, Optional[dict] compu_methods_by_name=None, Optional[list] memory_segments=None, Optional[list] modules_info=None, Optional[dict] mod_common_alignments=None
out: list axis_pts
func: extracts all AXIS_PTS blocks across modules with meta preservation, calibration offset, address extension, memory region, and ASAM byte span
examples: (T-21) `/begin AXIS_PTS AX_RPM "rpm" 0x801000 RPM RL_AX 0 CM 6 0 6000` -> list of 1 dict with `name='AX_RPM'`, `max_axis_points=6`, `asam_length=12`, `size_unknown=False`
module: s19_app/tui/a2l.py

_decode_scalar
req: R-A2L-READ.68
in: bytes raw, str decode_type, str decode_endian
out: Any value
func: decodes scalar bytes strictly for big or little endian and returns None for unsupported word-swapped byte orders
examples: (T-22) `_decode_scalar(b'\x01\x02\x03\x04', 'ULONG', 'msb_first_msw_last')` -> `None`
module: s19_app/tui/a2l.py

_decode_raw_value
req: R-A2L-READ.68
in: bytes raw_bytes, str decode_type, int element_count=1, str decode_endian='little'
out: tuple value_or_err
func: decodes scalar or array bytes returning an explicit error tuple when decode_endian is word-swapped
examples: (T-44) `_decode_raw_value(b'\x01\x02\x03\x04', 'ULONG', 1, 'msb_first_msw_last')` -> `(None, 'Unsupported byte order: msb_first_msw_last')`
module: s19_app/tui/a2l.py

_encode_curve_record_bytes
req: R-A2L-READ.68
in: dict tag, Sequence physical_values, dict compu_methods_by_name, dict compu_tabs_by_name, dict record_layouts_by_name
out: tuple encoded_or_err
func: packs curve or map component bytes returning a 3-tuple refusal when effective_byte_order is word-swapped
examples: (T-45) curve tag with `effective_byte_order='msb_first_msw_last'` -> `(None, 'Unsupported byte order: msb_first_msw_last', [])`
module: s19_app/tui/a2l.py

encode_physical_to_raw_bytes
req: R-A2L-READ.68
in: dict tag, Any physical_value, dict compu_methods_by_name, dict compu_tabs_by_name, dict record_layouts_by_name
out: tuple encoded_or_err
func: encodes physical value to raw bytes returning a 3-tuple refusal on word-swapped byte orders instead of silently packing little-endian
examples: (T-23) tag with `effective_byte_order='msb_first_msw_last'` -> `(None, 'Unsupported byte order: msb_first_msw_last', [])`
module: s19_app/tui/a2l.py

extract_a2l_tags
req: R-VH-014, R-VH-015, R-VH-016, R-VH-017, R-A2L-READ.68
in: list sections, Optional[dict] record_layouts_by_name=None, Optional[dict] compu_methods_by_name=None, Optional[list] errors=None, Optional[list] axis_pts_list=None, Optional[list] modules_info=None, Optional[dict] mod_common_alignments=None, Optional[list] memory_segments=None
out: list tags
func: extracts MEASUREMENT and CHARACTERISTIC tags with preserved AXIS_DESCR meta, nested VIRTUAL/DEPENDENT/BIT_OPERATION flags, module and extension metadata, calibration offset, ASAP2 1.7 byte orders, and additive ASAM byte sizing while keeping legacy tag length intact
examples: (T-24) `CHARACTERISTIC` with `/begin VIRTUAL_CHARACTERISTIC` -> `virtual=True`, `dependent=False`, `asam_length=None`, `size_unknown=False`; (T-25) `CHARACTERISTIC` with `/begin DEPENDENT_CHARACTERISTIC` -> `dependent=True`, `virtual=False`; (T-26) `CURVE` with `COM_AXIS` referencing `/begin AXIS_PTS` -> `asam_length` computed from AXIS_PTS point count
module: s19_app/tui/a2l.py

extract_declared_spans
req: R-VH-017
in: list sections, Optional[dict] record_layouts_by_name=None, bool include_metadata=False
out: list spans
func: extracts BLOB and INSTANCE declared spans preserving 4-key dicts by default and attaching module, module_index, address_extension, and start_line when include_metadata is True
examples: (T-27) `BLOB B1` inside second `MODULE M2` with `ECU_ADDRESS_EXTENSION 2` and `include_metadata=True` -> span carries `module='M2'`, `module_index=1`, `address_extension=2`
module: s19_app/tui/a2l.py

parse_a2l_file
req: R-VH-014, R-VH-016, R-VH-017, R-A2L-036.13
in: Path path, Optional[A2LProgress] progress=None
out: dict payload
func: orchestrates full A2L parsing returning marshal-safe payload with existing keys plus axis_pts, axis_pts_by_name, memory_segments, modules, mod_common_alignments, and unresolved_includes
examples: (T-28) A2L with `AXIS_PTS`, `MEMORY_LAYOUT`, and `/include` -> payload contains all 6 additive marshal-safe keys and round-trips through `a2l_cache_codec.encode_records`
module: s19_app/tui/a2l.py

_walk_nodes
req: R-VH-015
in: Iterable nodes, Optional[dict] mod_common, _DescribeMaps walked, dict a2l_data, int module_index=-1
out: None
func: walks A2L section tree assigning deterministic 0-based module indices to MODULE subtrees for scoped occupancy tracking
examples: (T-29) two `MODULE` blocks -> first subtree receives `module_index=0`, second receives `module_index=1`
module: s19_app/tui/a2l_definition.py

_walk_object_node
req: R-VH-015
in: dict node, str node_name, tuple parsed, int position, Optional[dict] mod_common, _DescribeMaps walked, int module_index=0
out: None
func: registers object section and non-virtual span entry with scope tuple `(module_index, address_extension)` while excluding virtual tags from occupancy entries
examples: (T-30) virtual `CHARACTERISTIC` at 0x0 -> omitted from `walked.span_entries`; (T-31) `MEASUREMENT` in module 1 ext 2 -> `walked.entry_scopes[position] == (1, 2)`
module: s19_app/tui/a2l_definition.py

_walk_declared_span
req: R-VH-015
in: dict node, str node_name, int position, _DescribeMaps walked, dict a2l_data, int module_index=0
out: None
func: registers BLOB or INSTANCE occupancy span entry and records non-default `(module_index, address_extension)` scope read directly from node
examples: (T-32) `BLOB` in module 1 -> `walked.entry_scopes[position] == (1, 0)`
module: s19_app/tui/a2l_definition.py

_walk_axis_pts_node
req: R-VH-015
in: dict node, int position, Optional[dict] mod_common, _DescribeMaps walked, dict a2l_data, int module_index=0
out: None
func: registers AXIS_PTS occupancy span entry and records non-default `(module_index, address_extension)` scope
examples: (T-33) `AXIS_PTS` in module 1 with `ECU_ADDRESS_EXTENSION 3` -> `walked.entry_scopes[position] == (1, 3)`
module: s19_app/tui/a2l_definition.py

_describe_one
req: R-VH-015, R-A2L-READ.68
in: str name, dict tags_by_name, dict object_sections_by_name, dict compu_methods_by_name, dict compu_tables_by_name, dict a2l_data, dict maps
out: Definition definition
func: builds scalar or text Definition refusing virtual objects (A2L-DEF-VIRTUAL), BIT_OPERATION objects (A2L-DEF-BITOP), and word-swapped byte orders (A2L-DEF-BYTEORDER)
examples: (T-34) `MEASUREMENT` with `/begin BIT_OPERATION RIGHT_SHIFT 2 /end BIT_OPERATION` -> `Refusal('A2L-DEF-BITOP', ...)`; (T-35) `CHARACTERISTIC` with `/begin VIRTUAL_CHARACTERISTIC` -> `Refusal('A2L-DEF-VIRTUAL', ...)`
module: s19_app/tui/a2l_definition.py

_describe_array
req: R-VH-015, R-A2L-READ.68
in: dict tag, Optional[dict] section, dict a2l_data, Definition base, dict maps
out: Definition definition
func: builds array, curve, or map Definition refusing virtual objects (A2L-DEF-VIRTUAL), BIT_OPERATION objects (A2L-DEF-BITOP), and word-swapped byte orders (A2L-DEF-BYTEORDER)
examples: (T-36) `VAL_BLK` with `/begin VIRTUAL_CHARACTERISTIC` -> `Refusal('A2L-DEF-VIRTUAL', ...)`
module: s19_app/tui/a2l_definition.py

_selected_bits
req: R-A2L-READ.68
in: int address, int byte_length, str byte_order, Optional[int] bit_mask
out: dict bits_by_address
func: maps scalar BIT_MASK bits onto ECU byte addresses across big, little, msb_first_msw_last, and msb_last_msw_first byte orders with fail-safe full span on odd word-swapped sizes
examples: (T-37) `_selected_bits(0x10, 4, 'msb_first_msw_last', 0x000000FF)` -> `{0x11: 0xFF}`; (T-38) `_selected_bits(0x10, 4, 'msb_last_msw_first', 0x000000FF)` -> `{0x12: 0xFF}`
module: s19_app/tui/a2l_definition.py

_shared_with
req: R-VH-015
in: Definition definition, _OccupancyIndex index, Optional[int] own_position, Callable mask_of, Callable materialize, Optional[Mapping] entry_scopes=None, Optional[tuple] own_scope=None
out: Optional[str] other_name
func: finds first overlapping non-exempt candidate within matching `(module_index, address_extension)` scope via keyword-only scope args checked before materialization preserving 5-arg callers and same-scope 0x0 write interlocks
examples: (T-39) two UWORD symbols at 0x1000 in modules 0 and 1 -> `None`; (T-40) two UWORD symbols at 0x0 in same module 0 ext 0 -> returns peer name (R-A2L-DEF.138)
module: s19_app/tui/a2l_definition.py

describe_definitions
req: R-VH-015
in: Iterable names, dict a2l_data
out: dict definitions
func: builds definitions and resolves scoped shared_with while skipping occupancy lookup for virtual-refused definitions
examples: (T-41) `describe_definitions(['V_M0', 'V_M1'], multi_mod_a2l)` at same address 0x1000 in distinct modules -> both `shared_with is None`
module: s19_app/tui/a2l_definition.py

build_describe_context
req: R-VH-015
in: dict a2l_data, Sequence names
out: DescribeContext context
func: builds frozen DescribeContext carrying frozen entry_scopes map for zero-allocation scoped occupancy checks
examples: (T-42) multi-module A2L -> `context._maps['entry_scopes']` contains frozen module/extension scopes
module: s19_app/tui/a2l_definition.py

describe_in_context
req: R-VH-015
in: Iterable names, DescribeContext context
out: dict definitions
func: describes requested names from frozen context using scoped shared_with matching describe_definitions identically
examples: (T-43) `describe_in_context(['A', 'B'], ctx)` on distinct-extension symbols at 0x1000 -> both `shared_with is None`
module: s19_app/tui/a2l_definition.py
