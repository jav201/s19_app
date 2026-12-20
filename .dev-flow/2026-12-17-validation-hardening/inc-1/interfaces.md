# Interfaces, s19_app validation hardening, increment 1

This file pins all shared constants, data structures, signatures, and invariants for `inc-1` (`s19_app/core.py`, `s19_app/hexfile.py`, `s19_app/cli.py`), updated for all E3 review rulings (`F-1` through `F-10`) and designed for downstream consumption by `inc-2` (`s19_app/folio_plugin/*`, `s19_app/render/hexview.py`) and `inc-4` (`s19_app/validation/*`, `s19_app/tui/app/mac_view.py`).

## Shared Conventions & Policy Constants

- **4-tier severity strings (lowercase for consistency with `ValidationSeverity`):** `"error"`, `"warning"`, `"info"`. (`"clean"` emits zero findings.)
- **Strict ASCII hexadecimal rule (`F-6`):**
  - `_STRICT_HEX_RE = re.compile(r"\A[0-9A-Fa-f]+\Z")` checked via `_STRICT_HEX_RE.fullmatch(token)` — rejects `+`, `-`, spaces, `_`, `0x`, trailing newlines, and non-ASCII Unicode digits in every hex field.
- **ASCII-only whitespace stripping (`F-6`):**
  - Always strip ONLY ASCII spaces/tabs/CR/LF (`token.strip(" \t\r\n")` on `str` or `raw.strip(b" \t\r\n")` on `bytes`). Never use bare `str.strip()` or `bytes.strip()`, which would silently swallow Unicode separators (`U+2028`, `U+2029`, `U+00A0`, `U+0085`) or control bytes (`\x0b`, `\x0c`, `\x1c`-`\x1f`).
- **Diagnostic text sanitization (`F-4`, `F-6`):**
  - Defined once in `s19_app/core.py` as `sanitize_diagnostic_text(text: str, *, max_len: int = 256) -> str` and imported by `hexfile.py` and `cli.py`.
  - **Import-census law (`test_tc653_safe_text_import_census`):** NEVER name this helper `safe_text` or `_CONTROL_SCRUB`, and NEVER import `safe_text` from `s19_app.utils`.
  - **Sequence-first order (linear-time, ReDoS-safe):**
    1. Strip 7-bit and 8-bit terminal escape sequences FIRST:
       - 7-bit/8-bit OSC: `(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)`
       - 7-bit/8-bit DCS/SOS/PM/APC: `(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c|$)`
       - 7-bit/8-bit CSI: `(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]`
       - Residual 2-byte ESC sequences: `\x1b[@-Z\\-_]`
    2. Strip individual control and directional characters: ASCII C0 (`\x00-\x1f`), DEL (`\x7f`), C1 (`\x80-\x9f`), Unicode line/paragraph separators (`\u2028`, `\u2029`), Arabic Letter Mark (`\u061c`), and bidi marks/overrides (`\u200e-\u200f`, `\u202a-\u202e`, `\u2066-\u2069`).
    3. Bound length to `max_len` (default `256`): if `len(cleaned) > max_len`, truncate to `cleaned[:max_len - 3] + "..."` (or `cleaned[:max_len]` if `max_len <= 3`).
- **Existing HLR-154 integrity notice tuples preserved unchanged:**
  - `S19_INTEGRITY_NOTICE_CODES = ("S19-NO-TERMINATOR", "S19-COUNT-MISMATCH", "S19-AFTER-TERMINATOR")`
  - `HEX_INTEGRITY_NOTICE_CODES = ("HEX-NO-EOF", "HEX-AFTER-EOF")`
  - `load_notice_code(err: dict) -> Optional[str]` matches `^((?:S19|HEX)-[A-Z0-9-]+)` so `S19-EMPTY`, `HEX-EMPTY`, and all 5 HLR-154 codes resolve cleanly.
- **Structured `load_errors` dict shape (backward compatible superset):**
  - Existing keys preserved: `"line_number": Optional[int]`, `"line": str` (sanitized and capped via `sanitize_diagnostic_text`), `"segment": str`, `"error": str` (sanitized and capped).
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
      "values": list[int],         # distinct valid byte values in first-seen source order (always tracked up to 256 even when writer_count > 16)
      "line_numbers": list[int],   # up to 16 1-based file line numbers in source order
      "record_types": list[str],   # matching record types ("S1"/"S2"/"S3" or "00") up to 16
      "message": str,              # concise ASD-STE100 single-line detail citing 0xADDR, up to 16 byte values (+N more), and lines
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
  - **None-safe deterministic sort key (`F-9`):**
    `(severity_rank, f["code"], f["line_number"] is None, f["line_number"] or 0, f["address"] is None, f["address"] or 0, f["message"])` where `severity_rank = {"error": 0, "warning": 1, "info": 2}`.
  - **Idempotency (`F-9`):** `get_warnings()`, `get_info_notices()`, `get_overlap_details()`, and `get_validation_findings()` are pure/idempotent queries returning fresh lists; repeated calls never duplicate entries.

## Performance & Shared Interval-Sweep Overlap Engine (`F-9`, `F-10`)

### `_compute_overlap_state(spans: list[tuple[int, int, int, str, Sequence[int]]]) -> dict[int, dict]`
- Defined in `s19_app/core.py` and shared by `S19File` and `IntelHexFile`.
- Input spans are `(start, end, line_number, record_type, payload_bytes)` for valid non-empty data segments (`end > start`) in original source order.
- **O(R) monotonic fast path:** Scan spans tracking `max_end = 0`. If every span satisfies `start >= max_end`, return `{}` immediately with zero dict allocation and zero per-byte work (critical for 8-32 MiB `R-TST.48` timing tests).
- **O(R log R) interval-sweep filter:** Otherwise sort `(start, end, idx)` by `(start, idx)`. Track `running_max_end = -1` and `active_max_idx = -1`. Whenever `start < running_max_end`, mark both `idx` and `active_max_idx` as overlapping; update `(running_max_end, active_max_idx)` whenever `end > running_max_end`. If no span is marked (out-of-order but non-overlapping image), return `{}` with zero per-byte work.
- **Exact source-order byte classification:** Iterate ONLY marked spans in original `idx` order. Track `first_writer[addr] = (val, line_no, rec_type)` for addresses in marked spans only; on 2nd+ writer, create/update compact entry `{"writer_count": int, "values": list[int], "values_set": set[int], "line_numbers": list[int], "record_types": list[str]}`:
  - Always increment `writer_count`.
  - Always record unseen `val` in `values` / `values_set` (bounded by 256 distinct byte values) EVEN AFTER `writer_count > MAX_OVERLAP_WRITER_SAMPLES (16)`, so 16 identical writes followed by a 17th conflicting write ALWAYS classifies as `"conflict"` (`F-10`).
  - Cap `line_numbers` and `record_types` at `MAX_OVERLAP_WRITER_SAMPLES = 16`.
- **Lazy formatting (`F-9`):** `_load()` stores only compact `_overlap_state` and formats at most `MAX_OVERLAP_LOG_SAMPLES = 10` sample messages per tier for logging; `get_overlap_details()` formats full ASD-STE100 detail dicts lazily and caches them (invalidated on mutation).

## §1 `s19_app/core.py`

### Constants
- `S19_ADDRESS_CEILING: dict[str, int] = {"S1": 1 << 16, "S2": 1 << 24, "S3": 1 << 32}`
- `S19_NO_PAYLOAD_TYPES: frozenset[str] = frozenset({"S5", "S6", "S7", "S8", "S9"})`
- `MAX_OVERLAP_WRITER_SAMPLES: int = 16`
- `MAX_OVERLAP_LOG_SAMPLES: int = 10`
- `MAX_DIAGNOSTIC_TEXT_LEN: int = 256`

### `SRecord.__init__(self, raw_line: str, *, line_number: Optional[int] = None) -> None`
- Strips ONLY ASCII `" \t\r\n"` (`raw_line.strip(" \t\r\n")`), NEVER bare `str.strip()` (`F-6`).
- Preserves existing check order (`S-1..S-8`) and existing error prefixes, sanitizing any echoed untrusted text via `sanitize_diagnostic_text(...)` (`F-6`):
  - `Invalid S-record format: <sanitized>`
  - `Unsupported S-record type: <sanitized>`
  - `Invalid byte count hex: <sanitized>`
  - `Length mismatch: expected <n> chars, found <m>`
  - `Line too short for address field`
  - `Invalid address hex: <sanitized>`
  - `Invalid data byte hex: <sanitized>`
  - `Invalid checksum hex: <sanitized>`
- Enforces `_STRICT_HEX_RE.fullmatch(...)` on byte count, address, every data byte, and checksum BEFORE `int(..., 16)`.
- Rejects non-empty payload on `S5`, `S6`, `S7`, `S8`, `S9` (`ValueError: Illegal data payload on <type> record: expected 0 bytes, found <n>`).
- Rejects address-space overflow on `S1` (`address + len(data) > 0x10000`), `S2` (`> 0x1000000`), `S3` (`> 0x100000000`) (`ValueError: Address overflow in <type> record: 0x<addr:X> + <n> byte(s) exceeds <bits>-bit ceiling`).
- Stores `self.line_number: Optional[int] = line_number`.
- Computes `self.valid = self._validate()`.

### `S19File._load(self) -> None`
- Reads file via `open(self.path, "rb")` in a single read; if a text-mode test double returns `str` (`tests/test_alp_s19_read_once.py`, `F-3`), converts `raw_bytes = raw_data.encode("utf-8")`.
- Strips leading UTF-8 BOM (`b"\xef\xbb\xbf"`) on `raw_bytes` BEFORE `raw_bytes.splitlines()` so a BOM-only file emits `S19-EMPTY` + `S19-NO-TERMINATOR` cleanly (`F-10`).
- Initializes `self.records = []`, `self.load_errors = []`, `self.warnings = []`, `self.info_notices = []`, `self.invalid_addresses: set[int] = set()`, `self._overlap_state: dict[int, dict] = {}`, `self._overlap_details_cache: Optional[List[dict]] = None`. Does NOT pre-allocate a full byte memory dict during `_load()` so 8-32 MiB load timing (`R-TST.48`) remains unaffected (`F-9`).
- Collects valid non-empty data spans `(record.address, record.address + len(record.data), line_number, record.type, record.data)` in a compact list for `_compute_overlap_state` and tracks `invalid_addresses` only on invalid data records (empty on valid files).
- Before first valid terminator:
  - Strips ASCII `b" \t\r\n"`; skips empty lines.
  - Decodes strictly as UTF-8 (`stripped.decode("utf-8")`); on `UnicodeDecodeError`, appends `load_errors` dict (`segment="format"`, `severity="error"`, `policy_code="S19_SYNTAX"`, `error="Invalid UTF-8: not valid UTF-8 text"`, `line=sanitize_diagnostic_text(stripped.decode("utf-8", errors="replace"))`) and continues.
  - Constructs `SRecord(line, line_number=line_number)`.
  - On `ValueError`: if `line[:2] in {"S1", "S2", "S3"}` and `len(line) >= 4`, increments `data_record_count`; appends `load_errors` dict (`segment="SRecord constructor"`, `severity="error"`, `policy_code` in `{"S19_ILLEGAL_PAYLOAD", "S19_ADDR_OVERFLOW", "S19_SYNTAX"}`, sanitized `line` and `error`).
  - On `SRecord`: appends to `self.records`.
    - If `not record.valid`: appends each validation error (`segment="validation"`, `severity="error"`, `policy_code="S19_CHECKSUM"`). For data records, increments `data_record_count` and adds range addresses to `self.invalid_addresses`. Never sets `terminator_seen` or `valid_s5_count` / `valid_s6_count`.
    - If `record.valid`:
      - `S1`/`S2`/`S3`: increments `data_record_count`; if `record.data`, appends span to `valid_spans`.
      - `S5`: increments `s5_seen_count`, updates `valid_s5_count = record.address`; on `s5_seen_count == 2`, records `WARNING` `S19_MULTIPLE_COUNT_RECORDS` in `self.warnings`.
      - `S6`: increments `s6_seen_count`, updates `valid_s6_count = record.address`; on `s6_seen_count == 2`, records `WARNING` `S19_MULTIPLE_COUNT_RECORDS` in `self.warnings`.
      - `S7`/`S8`/`S9`: sets `terminator_seen = True`.
- After first valid terminator:
  - Strips optional leading `b"\xef\xbb\xbf"` then ASCII `b" \t\r\n"`; skips empty lines; increments `trailing_records` without UTF-8 decoding.
  - Marks `trailing_has_srec_prefix = True` if `len(stripped) >= 2 and stripped[0] == ord("S") and 48 <= stripped[1] <= 57` (`S0`..`S9`, `F-10`).
- Post-loop finalization:
  - Runs `self._overlap_state = _compute_overlap_state(valid_spans)`.
  - `non_empty_lines == 0`: appends `S19-EMPTY` (`segment="integrity"`, `severity="error"`, `policy_code="S19_EMPTY"`, `error="S19-EMPTY: file contains no S-records"`). Co-emits `S19-NO-TERMINATOR` so HLR-154 guards always fire (`F-7`).
  - `not terminator_seen`: appends `S19-NO-TERMINATOR` (`segment="integrity"`, `severity="error"`, `policy_code="S19_NO_TERMINATOR"`, exact HLR-154 text).
  - `S5` check: if `valid_s5_count is not None`: if `data_record_count <= 0xFFFF` and `valid_s5_count != data_record_count` -> `S19-COUNT-MISMATCH`; elif `data_record_count > 0xFFFF` -> `INFO` `S19_S5_OVERFLOW_UNVERIFIABLE` in `self.info_notices`.
  - `S6` check: if `valid_s6_count is not None` and `data_record_count <= 0xFFFFFF` and `valid_s6_count != data_record_count` -> `S19-COUNT-MISMATCH`.
  - `trailing_records > 0`: appends `S19-AFTER-TERMINATOR` (`segment="integrity"`, exact HLR-154 text `"S19-AFTER-TERMINATOR: <n> record(s) after the terminator were ignored"`, `severity="error" if trailing_has_srec_prefix else "warning"`, `policy_code="S19_TRAILING_RECORDS" if trailing_has_srec_prefix else "S19_TRAILING_DATA"`, `trailing_kind="records" if trailing_has_srec_prefix else "padding"`). When `not trailing_has_srec_prefix`, also records a `WARNING` entry in `self.warnings`.
  - Logs bounded overlap summaries (at most `MAX_OVERLAP_LOG_SAMPLES = 10` per tier via `logger.error` / `logger.warning`) and existing `S19 load summary: ...` INFO line (`R-LOG-001.1`), sanitizing `self.path` and `S0` header text (`print_header`) via `sanitize_diagnostic_text` so stderr logging never leaks terminal escapes (`F-12`). `S19_MULTIPLE_COUNT_RECORDS` records `address=None` and `details={"record_type": ..., "count": ...}` (`F-14`). `set_bytes_at` rejects `bool` values (`F-14`).

### `S19File` Query, Mutation & Validation Methods
- `invalid_addresses: set[int]` (public attribute for `inc-2` parity with `IntelHexFile`).
- `get_memory_map(self, *, include_invalid: bool = True) -> Dict[int, int]`:
  - Rebuilds deterministically from `self.records`: valid data records are applied last-writer-wins; when `include_invalid=True`, invalid data records fill ONLY addresses not written by any valid data record (so valid bytes ALWAYS dominate corrupt bytes while invalid-only ranges remain visible for `case_04` red-range rendering); when `include_invalid=False`, returns strictly valid-checksum bytes only.
- `get_validated_memory_map(self) -> Dict[int, int]`: returns `self.get_memory_map(include_invalid=False)`.
- `get_record_for_address(self, address: int) -> tuple[SRecord, int]`: iterates `reversed(self.records)` preferring valid data records first (last-valid-writer-wins matching `get_memory_map()` and `R-IMG.1`), falling back to last invalid data record if no valid record covers `address`; raises `ValueError` if uncovered.
- `set_bytes_at(self, address: int, byte_list: list[int]) -> None` and `set_string_at(self, address: int, text: str, encoding: str = "ascii") -> None` (`F-9`):
  - Reject patching any overlapped address (checked via cached `_ensure_overlap_state()` in O(len(byte_list)) time — no full-file `_build_overlap_map()` OOM!) and reject patching invalid-only addresses (`ValueError` if no valid record covers an address).
  - After mutating `record.data`, recompute `record.checksum = record._calculate_checksum()`, `record.valid = record._validate()`, and invalidate overlap caches (`self._overlap_state = None`, `self._overlap_details_cache = None`).
- `get_overlap_details(self) -> List[dict]`: lazily formats and caches ASD-STE100 detail dicts from `_ensure_overlap_state()`, returning a fresh list copy (`[dict(d) for d in cached]`).
- `get_conflict_overlap_addresses(self) -> List[int]`: sorted conflict addresses only.
- `get_identical_overlap_addresses(self) -> List[int]`: sorted identical-byte overlap addresses only.
- `get_overlap_addresses(self) -> List[int]`: sorted union of all valid overlapped addresses (`conflict` + `identical`).
- `get_out_of_order_records(self) -> List[dict]`: iterates valid non-empty data records (`_is_data_record(r) and r.valid and len(r.data) > 0`), emitting exact 1-based `r.line_number or idx`, `address`, `prev_address`, `severity="info"`, `code="S19_NON_MONOTONIC"`, `message`.
- `get_warnings(self) -> List[dict]`: fresh combined list of `self.warnings` + identical-byte overlap warnings (without duplicating trailing padding).
- `get_info_notices(self) -> List[dict]`: fresh combined list of `self.info_notices` + `self.get_out_of_order_records()`.
- `get_validation_findings(self) -> List[dict]`: unified None-safe sorted 4-tier findings list (error-tier `load_errors` + conflict overlaps + `get_warnings()` + `get_info_notices()`). Never duplicates entries.
- `validate_all(self, *, strict: bool = False) -> bool`: `False` if `not self.records`, any `not r.valid`, any error-severity entry in `self.load_errors`, or any conflict overlap; under `strict=True`, also `False` if any warning exists in `self.get_warnings()` or warning-severity `load_errors`; `True` otherwise.

## §2 `s19_app/hexfile.py`

### Constants
- `HEX_CONTROL_LENGTHS: dict[int, int] = {0x01: 0, 0x02: 2, 0x03: 4, 0x04: 2, 0x05: 4}`
- `HEX_SUPPORTED_TYPES: frozenset[int] = frozenset({0x00, 0x01, 0x02, 0x03, 0x04, 0x05})`

### `HexRecord`
- `@dataclass` fields:
  - `record_type: int`
  - `address: int`
  - `data: List[int]`
  - `checksum: int`
  - `valid: bool`
  - `raw_line: str`
  - `line_number: Optional[int] = None`
  - `resolved_base: Optional[int] = None` — byte-0 resolved absolute address (after 64 KiB / 20-bit wrapping) for `record_type == 0x00`; `None` for control/unsupported records (`F-7`).
  - `validation_errors: List[str] = field(default_factory=list)` — populated with the exact diagnostic string whenever `valid == False` (`F-7`).

### `_resolve_hex_addresses(address: int, data_len: int, *, use_segment: bool, upper_address: int, segment_base: int) -> tuple[list[tuple[int, int, int]], Optional[int], bool, bool]` (`F-7`)
- Single shared address resolver used by BOTH valid and invalid-checksum `0x00` records so 33-bit addresses (`>= 0x100000000`) are structurally impossible.
- Returns `(spans, byte0_addr, wrapped_16, wrapped_20)` where `spans` is a list of 1–2 `(start_addr, src_offset, length)` slices covering `0..data_len`:
  - `use_segment == False`: `base = upper_address << 16`; `wrapped_16 = (data_len > 0) and (address + data_len > 0x10000)`; `wrapped_20 = False`; `byte0_addr = base + (address & 0xFFFF)`; bytes map to `base + ((address + offset) & 0xFFFF)`.
  - `use_segment == True`: `wrapped_16 = (data_len > 0) and (address + data_len > 0x10000)`; each byte maps to `raw_a = segment_base + ((address + offset) & 0xFFFF)`, `wrapped_20 = True` if any `raw_a >= 0x100000`, final `addr = raw_a & 0xFFFFF`; `byte0_addr = (segment_base + (address & 0xFFFF)) & 0xFFFFF`.

### `IntelHexFile._load(self) -> None`
- Reads binary bytes via `open(self.path, "rb")`, strips leading UTF-8 BOM (`b"\xef\xbb\xbf"`) on `raw_bytes` BEFORE `splitlines()` (`F-10`), then splits lines.
- Initializes `self.records = []`, `self.memory = {}` (single primary display memory dict, `F-9`), `self.invalid_addresses: set[int] = set()`, `self._invalid_only_addresses: set[int] = set()`, `self.load_errors = []`, `self.warnings = []`, `self.info_notices = []`, `self.start_address: Optional[int] = None`, `self._overlap_state = {}`, `self._overlap_details_cache = None`.
- Pre-EOF line validation order (`F-2` preserves locked `tests/test_hexfile.py::test_hex_parse_error_is_reported`!):
  1. Strip ASCII `b" \t\r\n"`; skip empty lines.
  2. Strict UTF-8 decode (`L-1`) -> `"Invalid UTF-8: not valid UTF-8 text"`.
  3. Missing `:` (`H-1`) -> `"Missing ':' prefix"`.
  4. `len(line) < 11` (`H-2`) -> `"Line too short: <n> chars"`.
  5. Fixed header hex fields BEFORE length check (`F-2`):
     - `line[1:3]` (`H-3`) -> `segment="parse"`, `"Invalid byte count hex: <sanitized>"`.
     - `line[3:7]` (`H-5`) -> `segment="parse"`, `"Invalid address hex: <sanitized>"`.
     - `line[7:9]` (`H-6`) -> `segment="parse"`, `"Invalid record type hex: <sanitized>"`.
  6. `len(line) != 11 + byte_count * 2` (`H-4`) -> `segment="length"`, `"Length mismatch: expected <n>, found <m>"`.
  7. Every data byte `line[i:i+2]` (`H-8`) -> `segment="parse"`, `"Invalid data byte hex: <sanitized>"`.
  8. Checksum `line[-2:]` (`H-9`) -> `segment="parse"`, `"Invalid checksum hex: <sanitized>"`.
- Record type, control length, and checksum validation:
  - Unsupported `record_type not in HEX_SUPPORTED_TYPES` -> `valid = False`, `err = f"Unsupported record type: {record_type:02X}"`, `validation_errors=[err]`, append `load_errors` (`segment="type"`, `policy_code="HEX_RECORD_INVALID"`), append `HexRecord(resolved_base=None)`, continue without state mutation.
  - Control record wrong length (`record_type in HEX_CONTROL_LENGTHS and len(data_bytes) != HEX_CONTROL_LENGTHS[record_type]`):
    - `0x02`: `"Invalid extended segment address record length"`
    - `0x04`: `"Invalid extended linear address record length"`
    - `0x01`: `f"Invalid EOF record length: expected 0 bytes, found {len(data_bytes)}"`
    - `0x03`: `f"Invalid start segment address record length: expected 4 bytes, found {len(data_bytes)}"`
    - `0x05`: `f"Invalid start linear address record length: expected 4 bytes, found {len(data_bytes)}"`
    - `valid = False`, populate `validation_errors`, append `load_errors` (`segment="type"`, `policy_code="HEX_RECORD_INVALID"`), append `HexRecord(resolved_base=None)`, continue without state mutation (`R-HEX.10`).
  - Checksum check (`(sum(all_bytes) & 0xFF) == 0`):
    - If `not valid`:
      - Append `load_errors` (`segment="checksum"`, `severity="error"`, `policy_code="HEX_CHECKSUM"`, `error="Checksum mismatch"`).
      - For `record_type == 0x00`: call `_resolve_hex_addresses(...)` (preventing 33-bit addresses, `F-7`); for each resolved address `addr`, add to `self.invalid_addresses`; if `addr not in self.memory`, write `self.memory[addr] = val` and add `addr` to `self._invalid_only_addresses` (so corrupt checksum NEVER overwrites an already-valid byte!). Append `HexRecord(valid=False, resolved_base=byte0_addr, validation_errors=["Checksum mismatch"])`.
      - For `record_type in {0x01, 0x02, 0x03, 0x04, 0x05}`: **ZERO state mutation** (`R-HEX.10` revised), append `HexRecord(valid=False, resolved_base=None, validation_errors=["Checksum mismatch"])`.
    - If `valid`:
      - Control records `01`–`05` with `address != 0`: append `WARNING` `HEX_NONZERO_CTRL_ADDR` to `self.warnings`.
      - `0x00`: call `_resolve_hex_addresses(...)`; if `wrapped_16`, append `WARNING` `HEX_64K_WRAP`; if `wrapped_20`, append `WARNING` `HEX_20BIT_WRAP`; for each span `(start_addr, src_off, length)`: write bytes to `self.memory`, remove overwritten addresses from `self._invalid_only_addresses`, and append span `(start_addr, start_addr + length, line_number, "00", data_bytes[src_off:src_off + length])` to `valid_spans`. Append `HexRecord(valid=True, resolved_base=byte0_addr)`.
      - `0x01`: sets `eof_seen = True`; append `HexRecord(valid=True, resolved_base=None)`.
      - `0x02`: `segment_base = ((data_bytes[0] << 8) | data_bytes[1]) << 4`, `use_segment = True`; append `HexRecord`.
      - `0x04`: `upper_address = (data_bytes[0] << 8) | data_bytes[1]`, `use_segment = False`; append `HexRecord`.
      - `0x03` / `0x05`: store raw big-endian 32-bit value `(d0 << 24) | (d1 << 16) | (d2 << 8) | d3` in `self.start_address` (last valid wins; preserving full CS:IP / EIP bits without loss, `F-7`); append `HexRecord`.
- Post-EOF loop (`F-7`):
  - After `eof_seen == True`, for each remaining raw line: strip optional leading `b"\xef\xbb\xbf"` then ASCII `b" \t\r\n"`; skip empty lines; increment `trailing_records` without UTF-8 decoding; mark `trailing_has_colon_prefix = True` if `stripped.startswith(b":")`.
- Post-loop finalization:
  - Runs `self._overlap_state = _compute_overlap_state(valid_spans)`.
  - `non_empty_lines == 0`: appends `HEX-EMPTY` (`segment="integrity"`, `severity="error"`, `policy_code="HEX_EMPTY"`, `error="HEX-EMPTY: file contains no Intel HEX records"`). Co-emits `HEX-NO-EOF` (`F-7`).
  - `not eof_seen`: appends `HEX-NO-EOF` (`segment="integrity"`, `severity="error"`, `policy_code="HEX_NO_EOF"`, exact HLR-154 text).
  - `trailing_records > 0`: appends `HEX-AFTER-EOF` (`segment="integrity"`, exact HLR-154 text `"HEX-AFTER-EOF: <n> record(s) after the EOF record were ignored"`, `severity="error" if trailing_has_colon_prefix else "warning"`, `policy_code="HEX_TRAILING_RECORDS" if trailing_has_colon_prefix else "HEX_TRAILING_DATA"`, `trailing_kind="records" if trailing_has_colon_prefix else "padding"`). When `not trailing_has_colon_prefix`, also records a `WARNING` entry in `self.warnings`.
  - Logs bounded overlap summaries (at most 10 per tier) and existing `HEX load summary: ...` INFO line (`R-LOG-001.2`).

### `IntelHexFile` Query & Validation Methods (exact parity with `S19File`)
- `invalid_addresses: set[int]` (public attribute for `inc-2` `build_range_validity_hex`).
- `get_validated_memory_map(self) -> Dict[int, int]`: returns `dict(self.memory)` when `not self._invalid_only_addresses` else `{a: b for a, b in self.memory.items() if a not in self._invalid_only_addresses}`.
- `get_overlap_details(self) -> List[dict]`
- `get_conflict_overlap_addresses(self) -> List[int]`
- `get_identical_overlap_addresses(self) -> List[int]`
- `get_overlap_addresses(self) -> List[int]`
- `get_out_of_order_records(self) -> List[dict]`: iterates valid non-empty `0x00` records comparing `record.resolved_base < previous_address` (byte-0 wrapped address, `F-7`), returning exact 1-based `record.line_number or idx`, `address`, `prev_address`, `severity="info"`, `code="HEX_NON_MONOTONIC"`, `message`.
- `get_warnings(self) -> List[dict]`
- `get_info_notices(self) -> List[dict]`
- `get_validation_findings(self) -> List[dict]`
- `validate_all(self, *, strict: bool = False) -> bool`

## §3 `s19_app/cli.py`

### Constants
- `STRICT_VERIFY_EXIT_CODE: int = 3`
- `MAX_VERIFY_DISPLAY_ITEMS: int = 10`
- `_S19_SUFFIXES: frozenset[str] = frozenset({".s19", ".s28", ".s37", ".srec", ".mot"})`
- `_HEX_SUFFIXES: frozenset[str] = frozenset({".hex", ".ihex"})`

### `_load_firmware_for_verify(file_path: str) -> Union[S19File, IntelHexFile]` (`F-8`, `F-11`)
- Unconditional non-blocking regular-file guard FIRST across ALL extensions: open with `os.open(file_path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))`, verify regular file (`stat.S_ISREG(st.st_mode)` — raise `OSError("Not a regular file")` for FIFO/device/dir even on `.s19`/`.hex` paths), reading at most `4096` bytes only when the extension is unknown/missing.
- Explicit extension routing next (never misroutes a corrupt `.s19` starting with `:`):
  - `suffix in _HEX_SUFFIXES` -> `IntelHexFile(file_path)`
  - `suffix in _S19_SUFFIXES` -> `_load_s19(file_path)`
- Unknown or missing extension: strip leading UTF-8 BOM (`b"\xef\xbb\xbf"`), iterate lines stripping ASCII `b" \t\r\n"`, find first non-empty line: if it starts with `b":"`, load `IntelHexFile(file_path)`, else `_load_s19(file_path)`.

### `build_parser() -> argparse.ArgumentParser`
- Adds `--strict` (`action="store_true"`, default `False`) to the `verify` subparser.
- Updates `verify` file help to note `.s19`/`.s28`/`.s37`/`.srec`/`.mot` and `.hex`/`.ihex` support.

### `dispatch(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int` (`F-8`)
- Under `args.command == "verify"`:
  - Wraps `_load_firmware_for_verify(args.file)` in `try ... except OSError as exc:` -> prints sanitized ASD-STE100 error using `rich.text.Text` (zero Rich markup injection!) and returns `1`.
  - Derives ALL findings and counts from `findings = firmware.get_validation_findings()` — **zero double-counting of checksum errors** (`F-8`).
  - Partitions into `error_findings`, `warning_findings`, `info_findings` and prints each non-empty category via `rich.text.Text` (safe against `[red]`, trailing `\`, ANSI, OSC, bidi), capping displayed rows to `MAX_VERIFY_DISPLAY_ITEMS = 10` per category + `... <N> more <category> omitted` while reporting exact uncapped counts in the final summary line (`Summary: <E> ERROR, <W> WARNING, <I> INFO`).
  - Exit codes:
    - `1` if `len(error_findings) > 0`
    - `3` (`STRICT_VERIFY_EXIT_CODE`) if `len(error_findings) == 0 and args.strict and len(warning_findings) > 0`
    - `0` otherwise.

## Cross-Increment Handoff Contracts (`F-1`, `F-4`, `F-10`)
- **`inc-2` (`s19_app/folio_plugin/engine.py`, `s19_app/render/hexview.py`):**
  - `folio_plugin/engine.py` removes `_replay_hex_records`, consumes `hex_file.get_validated_memory_map()` + `hex_file.get_overlap_details()` / `get_overlap_addresses()` + `s19.get_validated_memory_map()` + `s19.get_overlap_details()` (preserving `test_r_fplg_017_hex_bad_checksum_overlap_replay` with zero test changes), and returns `ImageLoadResult(snapshot=None, error=...)` when `record_count == 0` and any `load_errors` entry has `"Invalid UTF-8"` (preserving `test_r_fplg_018_binary_non_utf8_s19_rejected` with zero test changes).
  - `render/hexview.py` delegates `build_mem_map_s19(s19)` to `s19.get_memory_map()` and uses `hex_file.invalid_addresses` inside `build_range_validity_hex`.
- **Sanctioned test-law updates in `inc-1` E4 (operator-approved):**
  - Unfreeze `s19_app/core.py`, `s19_app/hexfile.py`, and `s19_app/validation` in `_ENGINE_PATHS` inside `tests/test_engine_unchanged.py` and `tests/test_tui_directionb.py` (with explicit comment citing this batch and post-merge re-freeze PR).
  - Leave `tests/test_core_srecord_validation.py` and `tests/test_hexfile.py` completely untouched (`test_tc032_engine_test_files_unmodified_vs_main`).
  - Bump `EXPECTED_SCANNED_TEST_FILES` in `tests/test_id_registry.py` for newly added `inc-1` test file(s).
