# Shared interfaces — folio-s19-plugin inc-1

Pinned contracts owned by `inc-1` and consumed read-only by `inc-2` (`dossier.py`, `__init__.py`) and `inc-3` (`screen.py`, `widgets.py`). All public functions and methods follow `PROJECT_RULES.md` docstrings (`Summary -> Args -> Returns -> Raises -> Data Flow -> Dependencies -> Example`) and Python 3.11+ typing (`from __future__ import annotations`).

## File Ownership (E4 parallel groups)

- **Group A (`query`)**: `s19_app/folio_plugin/query.py`
- **Group B (`engine`)**: `s19_app/folio_plugin/engine.py`

## Constants

### `s19_app/folio_plugin/query.py`

```python
QueryKind = Literal["txt", "glob", "re", "re!", "hex", "addr", "a2l"]

MAX_QUERY_TEXT_CHARS: int = 65536
MAX_QUERY_LINES: int = 200
MAX_REGEX_LEN: int = 256
MAX_GLOB_WILDCARD_SPAN: int = 64
MAX_HEX_PATTERN_BYTES: int = 128
MAX_LABEL_LEN: int = 64
MAX_ADDR_VALUE: int = 0xFFFFFFFF
```

### `s19_app/folio_plugin/engine.py`

```python
ImageFormat = Literal["S19", "HEX"]
RegionStatus = Literal["OK", "GAP", "OVERLAP"]
RuleStatusCode = Literal["OK", "SYNTAX_ERROR", "NO_A2L", "NO_MATCH", "TRUNCATED"]

SUPPORTED_S19_EXTENSIONS: frozenset[str] = frozenset({".s19", ".s28", ".s37", ".mot", ".srec"})
SUPPORTED_HEX_EXTENSIONS: frozenset[str] = frozenset({".hex", ".ihex"})
SUPPORTED_IMAGE_EXTENSIONS: tuple[str, ...] = (".hex", ".ihex", ".mot", ".s19", ".s28", ".s37", ".srec")

MAX_IMAGE_FILE_BYTES: int = 33554432       # 32 MiB
MAX_A2L_FILE_BYTES: int = 67108864         # 64 MiB
MAX_HITS_PER_RULE: int = 200
MAX_TOTAL_HITS: int = 1000
MAX_A2L_MATCHES_PER_RULE: int = 50
MAX_NEARBY_RADIUS: int = 256
DEFAULT_NEARBY_RADIUS: int = 32
MIN_HEATMAP_BINS: int = 8
MAX_HEATMAP_BINS: int = 256
MAX_TOP_ASCII_LEN: int = 64
```

## Frozen Data Records

### Group A (`s19_app/folio_plugin/query.py`)

- `NotationHint(frozen=True, slots=True)`:
  - `kind: QueryKind | Literal["comment", "label"]`
  - `syntax: str`
  - `aliases: tuple[str, ...]`
  - `example: str`
  - `summary: str`
- `ParsedQueryLine(frozen=True, slots=True)`:
  - `line_number: int` (1-based source line number)
  - `raw_line: str` (sanitized single-line display text)
  - `kind: QueryKind | None` (`None` only when line failed before kind resolved)
  - `pattern: str` (normalized pattern text)
  - `label: str` (sanitized optional label, `""` if absent)
  - `case_sensitive: bool` (`True` only for `re!`)
  - `hex_bytes: tuple[int | None, ...] = ()` (`0..255` or `None` for `??` wildcard)
  - `address: int | None = None` (`0..0xFFFFFFFF` for `addr`)
  - `compiled_regex: re.Pattern[bytes] | None = None` (for `glob`, `re`, `re!`)
  - `error: str | None = None` (non-empty sanitized syntax error when invalid)
- `QuerySpec(frozen=True, slots=True)`:
  - `lines: tuple[ParsedQueryLine, ...]` (both valid rules and syntax-error lines in 1-based source order)
  - `warnings: tuple[str, ...]` (e.g. text/line truncation warning)
  - `truncated: bool`

### Group B (`s19_app/folio_plugin/engine.py`)

- `ContiguousRun(frozen=True, slots=True)`:
  - `start: int`
  - `data: bytes` (non-empty contiguous decoded bytes; end = `start + len(data)`)
- `SegmentInfo(frozen=True, slots=True)`:
  - `start: int`
  - `end: int` (half-open)
  - `byte_count: int`
  - `has_overlap: bool`
  - `overlap_count: int`
  - `occupancy_ratio: float` (`0.0..1.0` relative to total image byte_count or segment span)
- `ImageSnapshot(frozen=True, slots=True)`:
  - `path: Path`
  - `file_size: int`
  - `format_name: ImageFormat`
  - `record_count: int`
  - `error_count: int`
  - `error_samples: tuple[str, ...]` (up to 5 sanitized error summaries)
  - `out_of_order_count: int`
  - `byte_count: int`
  - `min_addr: int | None`
  - `max_addr: int | None` (inclusive last decoded byte address, or `None` when empty)
  - `ranges: tuple[tuple[int, int], ...]` (sorted half-open `(start, end)`)
  - `segments: tuple[SegmentInfo, ...]`
  - `overlap_addresses: frozenset[int]`
  - `mem_map: Mapping[int, int]` (read-only `MappingProxyType`)
  - `contiguous_runs: tuple[ContiguousRun, ...]`
  - `head_sample: tuple[tuple[int, int], ...]` (first up to 16 `(address, byte_value)` pairs)
- `ImageLoadResult(frozen=True, slots=True)`:
  - `snapshot: ImageSnapshot | None`
  - `error: str | None`
- `A2LEnrichedTag(frozen=True, slots=True)`:
  - `name: str`
  - `section: str`
  - `address: int | None`
  - `byte_size: int`
  - `decode_type: str`
  - `raw_available: bool`
  - `raw_value: str` (sanitized string representation, `""` if unavailable)
  - `physical_value: str` (sanitized string representation, `""` if unavailable)
  - `unit: str`
  - `conversion_status: str`
  - `value_outside_limits: bool`
  - `overlap_conflict: bool`
- `A2LIndex(frozen=True, slots=True)`:
  - `path: Path`
  - `file_size: int`
  - `tag_count: int`
  - `parse_errors: tuple[str, ...]`
  - `from_cache: bool`
  - `tags: tuple[A2LEnrichedTag, ...]` (sorted deterministically by `(name.lower(), address or -1)`)
- `A2LLoadResult(frozen=True, slots=True)`:
  - `index: A2LIndex | None`
  - `error: str | None`
- `TopAsciiString(frozen=True, slots=True)`:
  - `address: int`
  - `text: str`
  - `length: int`
- `SearchHit(frozen=True, slots=True)`:
  - `rule_line: int`
  - `kind: QueryKind`
  - `label: str`
  - `address: int`
  - `length: int`
  - `matched_bytes: bytes`
  - `matched_text: str`
  - `context_ascii: str`
  - `has_overlap: bool`
- `HeatmapBin(frozen=True, slots=True)`:
  - `index: int`
  - `start_addr: int`
  - `end_addr: int` (half-open)
  - `byte_count: int`
  - `density: float` (`0.0..1.0`)
  - `hit_count: int`
  - `pin_count: int`
  - `has_overlap: bool`
- `NearbyByte(frozen=True, slots=True)`:
  - `address: int`
  - `value: int | None`
  - `is_target: bool`
  - `is_overlap: bool`
  - `byte_style: str`
- `NearbyRegion(frozen=True, slots=True)`:
  - `rule_line: int`
  - `source_kind: Literal["addr", "a2l"]`
  - `label: str`
  - `target_addr: int`
  - `target_len: int`
  - `window_start: int` (16-byte aligned)
  - `window_end: int` (half-open, 16-byte aligned)
  - `radius: int`
  - `status: RegionStatus`
  - `cells: tuple[NearbyByte, ...]`
  - `a2l_symbol: A2LEnrichedTag | None = None`
- `RuleExecutionSummary(frozen=True, slots=True)`:
  - `line_number: int`
  - `kind: QueryKind | None`
  - `raw_line: str`
  - `label: str`
  - `hit_count: int`
  - `region_count: int`
  - `truncated: bool`
  - `status_code: RuleStatusCode`
  - `diagnostic: str | None`
- `QueryRunResult(frozen=True, slots=True)`:
  - `query_spec: QuerySpec`
  - `hits: tuple[SearchHit, ...]`
  - `nearby_regions: tuple[NearbyRegion, ...]`
  - `heatmap_bins: tuple[HeatmapBin, ...]`
  - `pinned_addresses: tuple[int, ...]`
  - `rule_summaries: tuple[RuleExecutionSummary, ...]`
  - `total_hits: int`
  - `truncated: bool`

## Function Signatures

### `s19_app/folio_plugin/query.py`

- `sanitize_query_label(raw: str, max_len: int = MAX_LABEL_LEN) -> str`
- `check_regex_safety(pattern: str) -> str | None` (returns `None` when safe, or a short sanitized reason string when rejected)
- `parse_query_lines(text: str) -> QuerySpec`
- `build_notation_guide() -> tuple[NotationHint, ...]`
- `inline_notation_strip() -> str`

### `s19_app/folio_plugin/engine.py`

- `load_image_snapshot(path: Path, max_bytes: int = MAX_IMAGE_FILE_BYTES) -> ImageLoadResult`
- `load_a2l_index(a2l_path: Path, snapshot: ImageSnapshot, max_bytes: int = MAX_A2L_FILE_BYTES) -> A2LLoadResult`
- `extract_top_ascii(snapshot: ImageSnapshot, min_len: int = 4, limit: int = 8) -> tuple[TopAsciiString, ...]`
- `extract_nearby_region(snapshot: ImageSnapshot, target_addr: int, target_len: int = 1, radius: int = DEFAULT_NEARBY_RADIUS, *, rule_line: int = 0, source_kind: Literal["addr", "a2l"] = "addr", label: str = "", a2l_symbol: A2LEnrichedTag | None = None) -> NearbyRegion`
- `build_heatmap_bins(snapshot: ImageSnapshot, hits: Sequence[SearchHit] = (), pinned_addresses: Sequence[int] = (), width: int = 64) -> tuple[HeatmapBin, ...]`
- `run_query_list(snapshot: ImageSnapshot, query_spec: QuerySpec, *, a2l_index: A2LIndex | None = None, radius: int = DEFAULT_NEARBY_RADIUS, heatmap_width: int = 64, max_hits_per_rule: int = MAX_HITS_PER_RULE, max_total_hits: int = MAX_TOTAL_HITS) -> QueryRunResult`
