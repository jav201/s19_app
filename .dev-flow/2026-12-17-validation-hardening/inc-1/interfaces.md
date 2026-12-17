# Interfaces, s19_app validation hardening, increment 1

This file pins all shared constants, data structures, signatures, and invariants for `inc-1` (`s19_app/core.py`, `s19_app/hexfile.py`, `s19_app/cli.py`), designed for downstream consumption by `inc-2` (`s19_app/folio_plugin/*`, `s19_app/render/hexview.py`) and `inc-4` (`s19_app/validation/*`, `s19_app/tui/app/mac_view.py`).

## Shared Conventions & Policy Constants

- **4-tier severity strings (lowercase for consistency with `ValidationSeverity`):** `"error"`, `"warning"`, `"info"`. (`"clean"` emits zero findings.)
- **Strict ASCII hexadecimal rule:** `_STRICT_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")` — rejects `+`, `-`, spaces, `_`, `0x`, and non-ASCII Unicode digits in every hex field.
- **Line sanitization for CLI & ASD-STE100 diagnostics:** Strip ASCII C0 (`\x00-\x1f`), DEL (`\x7f`), C1 (`\x80-\x9f`), ANSI CSI/OSC escapes, Unicode line/paragraph separators (`\u2028`, `\u2029`), and bidi overrides (`\u202a-\u202e`, `\u2066-\u2069`, `\u200e-\u200f`) before formatting or printing untrusted file text.
- **Existing HLR-154 integrity notice tuples preserved unchanged:**
  - `S19_INTEGRITY_NOTICE_CODES = ("S19-NO-TERMINATOR", "S19-COUNT-MISMATCH", "S19-AFTER-TERMINATOR")`
  - `HEX_INTEGRITY_NOTICE_CODES = ("HEX-NO-EOF", "HEX-AFTER-EOF")`
  - `load_notice_code(err: dict) -> Optional[str]` continues matching `^((?:S19|HEX)-[A-Z0-9-]+)` so `S19-EMPTY`, `HEX-EMPTY`, and all 5 HLR-154 codes resolve cleanly.
- **Structured `load_errors` dict shape (backward compatible superset):**
  - Existing keys preserved: `"line_number": Optional[int]`, `"line": str`, `"segment": str`, `"error": str`.
  - Additive metadata keys on every newly created entry: `"severity": "error" | "warning"` and `"policy_code": str` (plus `"trailing_kind": "records" | "padding"` on `S19-AFTER-TERMINATOR` / `HEX-AFTER-EOF`).
  - Default severity when absent on synthetic legacy dicts: `"error"`.
- **Structured overlap detail dict shape (`get_overlap_details()` on both `S19File` and `IntelHexFile`):**
  ```python
  {
      "address": int,              # exact byte address
      "kind": str,                 # "conflict" | "identical"
      "severity": str,             # "error" (conflict) | "warning" (identical)
      "code": str,                 # S19_OVERLAP_CONFLICT | S19_OVERLAP_IDENTICAL | HEX_OVERLAP_CONFLICT | HEX_OVERLAP_IDENTICAL
      "writer_count": int,         # exact total valid writers at this address (>= 2)
      "values": list[int],         # distinct valid byte values in first-seen order
      "line_numbers": list[int],   # up to 16 1-based file line numbers
      "record_types": list[str],   # matching record types ("S1"/"S2"/"S3" or "00") up to 16
      "message": str,              # concise ASD-STE100 single-line detail citing 0xADDR, bytes, lines
  }
  ```
- **Structured validation finding dict shape (`get_validation_findings()` on both `S19File` and `IntelHexFile`):**
  ```python
  {
      "severity": str,             # "error" | "warning" | "info"
      "code": str,                 # canonical policy code
      "line_number": Optional[int],
      "address": Optional[int],
      "message": str,              # concise ASD-STE100 single-line diagnostic
      "details": dict[str, str],
  }
  ```

## §1 `s19_app/core.py`

### Constants
- `S19_ADDRESS_CEILING: dict[str, int] = {"S1": 1 << 16, "S2": 1 << 24, "S3": 1 << 32}`
- `S19_NO_PAYLOAD_TYPES: frozenset[str] = frozenset({"S5", "S6", "S7", "S8", "S9"})`
- `MAX_OVERLAP_WRITER_SAMPLES: int = 16`
- `MAX_OVERLAP_LOG_SAMPLES: int = 10`

### `SRecord.__init__(self, raw_line: str, *, line_number: Optional[int] = None) -> None`
- Preserves existing check order (`S-1..S-8` in `CTX-S19`) and existing error messages (`Invalid S-record format: ...`, `Unsupported S-record type: ...`, `Invalid byte count hex: ...`, `Length mismatch: expected ... chars, found ...`, `Line too short for address field`, `Invalid address hex: ...`, `Invalid data byte hex: ...`, `Invalid checksum hex: ...`).
- Enforces `_STRICT_HEX_RE` on byte count, address, every data byte, and checksum BEFORE `int(..., 16)` so signed/spaced/underscored/`0x` inputs raise `ValueError`.
- Rejects non-empty payload on `S5`, `S6`, `S7`, `S8`, `S9` (`ValueError: Illegal data payload on <type> record: expected 0 bytes, found <n>`).
- Rejects address-space overflow on `S1` (`address + len(data) > 0x10000`), `S2` (`> 0x1000000`), `S3` (`> 0x100000000`) (`ValueError: Address overflow in <type> record: 0x<addr:X> + <n> byte(s) exceeds <bits>-bit ceiling`).
- Stores `self.line_number: Optional[int] = line_number`.
- Computes `self.valid = self._validate()` (checksum mismatch sets `self.valid = False` and populates `self.validation_errors`).

### `S19File._load(self) -> None`
- Reads file in binary (`open(self.path, "rb")`) and splits via `raw_bytes.splitlines()` (uniform CR / LF / CRLF handling; never crashes on non-UTF-8 bytes).
- Strips leading UTF-8 BOM (`b"\xef\xbb\xbf"`) on line 1 only.
- Tracks `non_empty_lines`, `terminator_seen`, `trailing_records`, `trailing_has_srec_prefix`, `data_record_count`, `valid_s5_count`, `valid_s6_count`, `s5_seen_count`, `s6_seen_count`.
- Initializes `self.warnings: List[dict] = []`, `self.info_notices: List[dict] = []`, `self.invalid_addresses: set[int] = set()`, `self._valid_memory: Dict[int, int] = {}`, `self._display_memory: Dict[int, int] = {}`, `self._overlap_map_cache`, `self._overlap_details_cache: Optional[List[dict]] = None`.
- Before terminator:
  - Decodes non-empty stripped line strictly as UTF-8 (`stripped.decode("utf-8")`); on `UnicodeDecodeError`, appends `load_errors` dict with `segment="format"`, `severity="error"`, `policy_code="S19_SYNTAX"`, `error="Invalid UTF-8: not valid UTF-8 text"` and continues.
  - Constructs `SRecord(line, line_number=line_number)`.
  - On `ValueError`: if `line[:2] in {"S1", "S2", "S3"}` and `len(line) >= 4`, increments `data_record_count` (preserving `test_tc_b99_08_damaged_data_line_no_false_count_mismatch`, while pure unrelated garbage like `not-a-record` does NOT increment `data_record_count`). Appends `load_errors` dict (`segment="SRecord constructor"`, `severity="error"`, `policy_code="S19_SYNTAX"` or `"S19_ILLEGAL_PAYLOAD"` / `"S19_ADDR_OVERFLOW"`).
  - On valid vs invalid `SRecord`:
    - Always appends `record` to `self.records`.
    - If `not record.valid`: appends each validation error to `self.load_errors` (`segment="validation"`, `severity="error"`, `policy_code="S19_CHECKSUM"`). For data records, records addresses in `self.invalid_addresses`, populates `self._display_memory` ONLY at addresses not already in `self._valid_memory` (so corrupt checksum NEVER overwrites a valid byte!), and counts `data_record_count += 1`. Does **NOT** set `terminator_seen` on invalid `S7`/`S8`/`S9`, and does **NOT** update `valid_s5_count` / `valid_s6_count` on invalid `S5`/`S6`.
    - If `record.valid`:
      - Data record (`S1`/`S2`/`S3`): `data_record_count += 1`; writes bytes into both `self._valid_memory` and `self._display_memory` (last-valid-writer-wins); updates bounded per-address overlap tracker (`first_writer` -> `_overlap_state`) in O(len(data)) time.
      - `S5`: increments `s5_seen_count`; updates `valid_s5_count = record.address`; if `s5_seen_count == 2`, records `WARNING` `S19_MULTIPLE_COUNT_RECORDS`.
      - `S6`: increments `s6_seen_count`; updates `valid_s6_count = record.address`; if `s6_seen_count == 2`, records `WARNING` `S19_MULTIPLE_COUNT_RECORDS`.
      - `S7`/`S8`/`S9`: sets `terminator_seen = True`.
- After first valid terminator:
  - Counts every non-empty raw byte line (`trailing_records += 1`) without UTF-8 decoding (so raw `0xFF` padding never fails).
  - Marks `trailing_has_srec_prefix = True` if any trailing line starts with `S` followed by ASCII digit `0`–`9`.
- Post-loop integrity finalization:
  - If `non_empty_lines == 0`: appends `S19-EMPTY` (`severity="error"`, `policy_code="S19_EMPTY"`, `segment="integrity"`, `error="S19-EMPTY: file contains no S-records"`).
  - If `not terminator_seen`: appends `S19-NO-TERMINATOR` (`severity="error"`, `policy_code="S19_NO_TERMINATOR"`, `segment="integrity"`, exact HLR-154 text).
  - `S5` check: if `valid_s5_count is not None`: if `data_record_count <= 0xFFFF` and `valid_s5_count != data_record_count` -> appends `S19-COUNT-MISMATCH` (`severity="error"`, `policy_code="S19_COUNT_MISMATCH"`, exact HLR-154 text); elif `data_record_count > 0xFFFF` -> appends `INFO` `S19_S5_OVERFLOW_UNVERIFIABLE` to `self.info_notices`.
  - `S6` check: if `valid_s6_count is not None` and `data_record_count <= 0xFFFFFF` and `valid_s6_count != data_record_count` -> appends `S19-COUNT-MISMATCH` (`severity="error"`, `policy_code="S19_COUNT_MISMATCH"`, exact HLR-154 text).
  - Trailing check: if `trailing_records > 0`:
    - `is_records = trailing_has_srec_prefix`
    - Appends `S19-AFTER-TERMINATOR` to `self.load_errors` with exact HLR-154 text `"S19-AFTER-TERMINATOR: <n> record(s) after the terminator were ignored"`, `severity="error" if is_records else "warning"`, `policy_code="S19_TRAILING_RECORDS" if is_records else "S19_TRAILING_DATA"`, `trailing_kind="records" if is_records else "padding"`.
    - When `not is_records`, also mirrors a `WARNING` entry into `self.warnings`.
  - Emits structured overlap logs (`logger.error` on conflicts, `logger.warning` on identical byte overwrites with exact ASD-STE100 sample details) and existing `S19 load summary: path=... records=... errors=... validation_errors=... parse_errors=...` INFO log line (`R-LOG-001.1`).

### `S19File` Query & Validation Methods
- `get_memory_map(self, *, include_invalid: bool = True) -> Dict[int, int]`:
  - Returns last-writer-wins memory map; when `include_invalid=True` (default, preserving TUI repair-view contract `R-VAL.57`/`R-VAL.58` for `case_04`), valid bytes always dominate invalid-checksum bytes at the same address, while invalid-only addresses remain visible for red-range rendering; when `include_invalid=False`, returns strictly valid-checksum bytes only. Note: dynamically reflects in-place mutations from `set_bytes_at`/`set_string_at` by rebuilding from `self.records` cleanly (valid records overwrite invalid records; last valid wins).
- `get_validated_memory_map(self) -> Dict[int, int]`:
  - Convenience alias for `self.get_memory_map(include_invalid=False)` — strictly valid-checksum data bytes only.
- `get_record_for_address(self, address: int) -> tuple[SRecord, int]`:
  - Iterates `reversed(self.records)` preferring valid data records first (last-valid-writer-wins matching `get_memory_map()` and `R-IMG.1`), falling back to last invalid data record if no valid record covers `address`. Raises `ValueError` if uncovered.
- `get_overlap_details(self) -> List[dict]`:
  - Computes and returns sorted ASD-STE100 overlap detail dicts over valid data records (`S1`/`S2`/`S3`), distinguishing `"conflict"` (`ERROR`, `S19_OVERLAP_CONFLICT`) from `"identical"` (`WARNING`, `S19_OVERLAP_IDENTICAL`).
- `get_conflict_overlap_addresses(self) -> List[int]`:
  - Sorted addresses of `"conflict"` overlaps only.
- `get_identical_overlap_addresses(self) -> List[int]`:
  - Sorted addresses of `"identical"` overlaps only.
- `get_overlap_addresses(self) -> List[int]`:
  - Sorted union of all overlapped addresses (`conflict` + `identical`) over valid data records (preserving backward compatibility).
- `get_out_of_order_records(self) -> List[dict]`:
  - Iterates valid non-empty data records (`_is_data_record(r) and r.valid and len(r.data) > 0`), compares `r.address < previous_address`, returns dicts `{"line_number": r.line_number or idx, "address": r.address, "prev_address": previous_address, "severity": "info", "code": "S19_NON_MONOTONIC", "message": ...}`. Zero-length data records never trigger or alter `previous_address`.
- `get_warnings(self) -> List[dict]` and `get_info_notices(self) -> List[dict]`:
  - Returns WARNING-tier (including identical-byte overlaps, multiple S5/S6, trailing non-record padding) and INFO-tier (non-monotonic records, S5 > 65535 unverifiable) structured findings.
- `get_validation_findings(self) -> List[dict]`:
  - Unified sorted 4-tier findings list combining error-tier `load_errors`, conflict overlaps, warnings, and info notices (sorted by severity rank `error < warning < info`, code, line_number, address, message).
- `validate_all(self, *, strict: bool = False) -> bool`:
  - Returns `False` if `not self.records`, any `not r.valid`, any error-severity entry in `self.load_errors`, or any conflicting-byte overlap.
  - Under `strict=True`, also returns `False` if any warning-severity entry exists in `self.load_errors` or `self.get_warnings()`.
  - Returns `True` otherwise.

## §2 `s19_app/hexfile.py`

### Constants
- `HEX_CONTROL_LENGTHS: dict[int, int] = {0x01: 0, 0x02: 2, 0x03: 4, 0x04: 2, 0x05: 4}`
- `HEX_SUPPORTED_TYPES: frozenset[int] = frozenset({0x00, 0x01, 0x02, 0x03, 0x04, 0x05})`

### `HexRecord`
- `@dataclass` fields: `record_type: int`, `address: int`, `data: List[int]`, `checksum: int`, `valid: bool`, `raw_line: str`, `line_number: Optional[int] = None`, `resolved_base: Optional[int] = None`, `validation_errors: List[str] = field(default_factory=list)`.

### `IntelHexFile._load(self) -> None`
- Preserves binary read + `data.splitlines()` (CR/LF/CRLF).
- Strips leading UTF-8 BOM (`b"\xef\xbb\xbf"`) on line 1 only.
- Tracks `non_empty_lines`, `upper_address = 0`, `segment_base = 0`, `use_segment = False`, `eof_seen = False`, `trailing_records = 0`, `trailing_has_colon_prefix = False`.
- Initializes `self.memory: Dict[int, int] = {}`, `self.valid_memory: Dict[int, int] = {}`, `self.invalid_addresses: set[int] = set()`, `self.warnings: List[dict] = []`, `self.info_notices: List[dict] = []`, `self.start_address: Optional[int] = None`.
- Strict pre-EOF line validation in exact `CTX-HEX` defect order (`L-1`, `H-1..H-9`):
  1. `L-1` UTF-8 decode failure -> `"Invalid UTF-8: not valid UTF-8 text"`.
  2. `H-1` missing `:` -> `"Missing ':' prefix"`.
  3. `H-2` `len(line) < 11` -> `"Line too short: <n> chars"`.
  4. `H-3` `line[1:3]` fails `_STRICT_HEX_RE` -> `"Invalid byte count hex: <xx>"` (`segment="parse"`).
  5. `H-4` `len(line) != 11 + byte_count * 2` -> `"Length mismatch: expected <n>, found <m>"` (`segment="length"`).
  6. `H-5` `line[3:7]` fails `_STRICT_HEX_RE` -> `"Invalid address hex: <xxxx>"` (`segment="parse"`).
  7. `H-6` `line[7:9]` fails `_STRICT_HEX_RE` -> `"Invalid record type hex: <xx>"` (`segment="parse"`).
  8. `H-8` any data byte `line[i:i+2]` fails `_STRICT_HEX_RE` -> `"Invalid data byte hex: <xx>"` (`segment="parse"`).
  9. `H-9` `line[-2:]` fails `_STRICT_HEX_RE` -> `"Invalid checksum hex: <xx>"` (`segment="parse"`).
- Note on check order for `H-7` (unsupported record type) vs `H-8`/`H-9` and `checksum`:
  - Check hex validity of all fields first (no `ValueError` escape), verify checksum (`calc == 0`), verify `record_type in HEX_SUPPORTED_TYPES`, and verify control-record exact payload length (`HEX_CONTROL_LENGTHS`).
  - If `record_type not in HEX_SUPPORTED_TYPES`: record `valid = False`, append error (`segment="type"`, `policy_code="HEX_RECORD_INVALID"`, `error=f"Unsupported record type: {record_type:02X}"`), append `HexRecord`, continue without state mutation.
  - If `record_type in HEX_CONTROL_LENGTHS` and `len(data_bytes) != HEX_CONTROL_LENGTHS[record_type]`:
    - Record `valid = False`, append error (`segment="type"`, `policy_code="HEX_RECORD_INVALID"`, keeping exact existing messages for `02` `"Invalid extended segment address record length"` and `04` `"Invalid extended linear address record length"`, and clear ASD-STE100 messages for `01`/`03`/`05`), append `HexRecord`, continue without mutating `segment_base`, `upper_address`, `use_segment`, or `eof_seen`!
  - If checksum mismatch (`not valid`):
    - Append `load_errors` (`segment="checksum"`, `severity="error"`, `policy_code="HEX_CHECKSUM"`, `error="Checksum mismatch"`).
    - Append `HexRecord(valid=False, ...)`.
    - For `record_type == 0x00`: resolve addresses using the current (uncorrupted) base, add each address to `self.invalid_addresses`, write to diagnostic `self.memory` ONLY if `addr not in self.valid_memory` (so corrupt bytes NEVER overwrite valid bytes and NEVER enter `self.valid_memory`!).
    - For `record_type in {0x01, 0x02, 0x03, 0x04, 0x05}`: **ZERO state mutation** (`R-HEX.10` revised: neither `segment_base`, `upper_address`, `use_segment`, `start_address`, nor `eof_seen` changes!).
  - If `valid`:
    - Control records `01`–`05` with `address != 0`: append `WARNING` `HEX_NONZERO_CTRL_ADDR` to `self.warnings`.
    - `0x00` (data):
      - Under `use_segment == False`: `base = upper_address << 16`; if `data_bytes` and `address + len(data_bytes) > 0x10000`, record `WARNING` `HEX_64K_WRAP`; byte `offset` resolves to `base + ((address + offset) & 0xFFFF)` (always `< 0x100000000`).
      - Under `use_segment == True`: `base = segment_base`; `wrapped_16 = bool(data_bytes) and (address + len(data_bytes) > 0x10000)`; each byte computes `raw_a = segment_base + ((address + offset) & 0xFFFF)`, checks `raw_a >= 0x100000` -> `wrapped_20 = True`, final `addr = raw_a & 0xFFFFF`; emits `HEX_64K_WRAP` if `wrapped_16` and `HEX_20BIT_WRAP` if `wrapped_20`.
      - Writes each resolved `(addr, val)` into both `self.valid_memory` and `self.memory` (last-valid-writer-wins), updates bounded per-address overlap tracker, and tracks non-monotonic order over non-empty valid `0x00` records (`HEX_NON_MONOTONIC`, `INFO`, exact 1-based `line_number`).
    - `0x01`: sets `eof_seen = True`.
    - `0x02`: `segment_base = ((data_bytes[0] << 8) | data_bytes[1]) << 4`, `use_segment = True`.
    - `0x04`: `upper_address = (data_bytes[0] << 8) | data_bytes[1]`, `use_segment = False`.
    - `0x03` / `0x05`: extracts 32-bit `start_address` without adding memory bytes or changing base.
- Post-EOF and finalization:
  - Empty file (`non_empty_lines == 0`): appends `HEX-EMPTY` (`severity="error"`, `policy_code="HEX_EMPTY"`).
  - `not eof_seen`: appends `HEX-NO-EOF` (`severity="error"`, `policy_code="HEX_NO_EOF"`, exact HLR-154 text).
  - `trailing_records > 0`: appends `HEX-AFTER-EOF` (exact HLR-154 text, `severity="error"` + `policy_code="HEX_TRAILING_RECORDS"` + `trailing_kind="records"` if `trailing_has_colon_prefix`, else `severity="warning"` + `policy_code="HEX_TRAILING_DATA"` + `trailing_kind="padding"` and mirrors into `self.warnings`).
  - Structured overlap logging + existing `HEX load summary: path=... records=... addresses=... errors=...` INFO log line (`R-LOG-001.2`).

### `IntelHexFile` Query & Validation Methods (exact parity with `S19File`)
- `get_validated_memory_map(self) -> Dict[int, int]`
- `get_overlap_details(self) -> List[dict]`
- `get_conflict_overlap_addresses(self) -> List[int]`
- `get_identical_overlap_addresses(self) -> List[int]`
- `get_overlap_addresses(self) -> List[int]`
- `get_out_of_order_records(self) -> List[dict]`
- `get_warnings(self) -> List[dict]`
- `get_info_notices(self) -> List[dict]`
- `get_validation_findings(self) -> List[dict]`
- `validate_all(self, *, strict: bool = False) -> bool`

## §3 `s19_app/cli.py`

### Constants
- `STRICT_VERIFY_EXIT_CODE: int = 3`
- `_HEX_SUFFIXES: frozenset[str] = frozenset({".hex", ".ihex"})`

### `build_parser() -> argparse.ArgumentParser`
- Adds `--strict` (`action="store_true"`, default `False`) to the `verify` subparser.
- Updates `verify` file help to note `.s19`/`.s28`/`.s37`/`.srec`/`.mot` and `.hex`/`.ihex` support.

### `dispatch(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int`
- Preserves `_load_s19(path)` seam for S19 commands and adds `_load_firmware_for_verify(path)` (loads `IntelHexFile` for `.hex`/`.ihex` or `:`-sniffed files, `_load_s19` otherwise).
- Under `args.command == "verify"`:
  - Sanitizes all untrusted text and escapes Rich markup before `console.print`.
  - Reports:
    1. Load / syntax / integrity errors (`severity == "error"` in `get_errors()`) and invalid checksum records.
    2. Conflicting-byte overlaps (`ERROR`, showing up to 10 ASD-STE100 detail lines with hex address, byte values, and 1-based line numbers + `... N more`).
    3. Warnings (`WARNING`, including identical-byte overwrites with ASD-STE100 hex address, identical byte value, and 1-based line numbers, plus wrap/non-zero-ctrl/multiple-count/trailing-padding warnings).
    4. Informational non-monotonic ordering notices (`INFO`, up to 10 with 1-based line numbers).
    5. Concise final summary line with exact `ERROR`, `WARNING`, and `INFO` counts.
  - Exit codes:
    - `1` if `error_count > 0` (including empty file, parse/syntax error, checksum error, missing terminator/EOF, count mismatch, trailing records, conflicting-byte overlap).
    - `3` (`STRICT_VERIFY_EXIT_CODE`) if `error_count == 0 and args.strict and warning_count > 0`.
    - `0` otherwise.
