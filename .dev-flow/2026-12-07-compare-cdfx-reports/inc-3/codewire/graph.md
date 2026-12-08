# Code-Wire Graph — INC 3 Headless A2L Compare & Reports (post-E3 rulings)

Batch `2026-12-07-compare-cdfx-reports`, increment 3.

## Entities

[Dataclass: A2lFileRef]
  label: str
  path: str
  total_symbols: int
  parse_errors: int
  duplicate_names: Tuple[str, ...]

[Dataclass: A2lCompareRow]
  name: str
  kind: str
  risk_tier: str
  addr_a: Optional[int]
  addr_b: Optional[int]
  addr_offset: Optional[int]
  changed_fields: Tuple[Tuple[str, str, str], ...]
  attrs_a: Dict[str, str]
  attrs_b: Dict[str, str]
  note: str

[Dataclass: A2lBlockDiffRow]
  block_type: str
  name: str
  status: str
  summary_a: str
  summary_b: str

[Dataclass: A2lCompareResult]
  a2l_a: A2lFileRef
  a2l_b: A2lFileRef
  rows: Tuple[A2lCompareRow, ...]
  block_diffs: Tuple[A2lBlockDiffRow, ...]
  counts: Dict[str, int]
  errors_a: Tuple[str, ...]
  errors_b: Tuple[str, ...]
  addr_min: Optional[int]
  addr_max: Optional[int]
  diagnostics: Tuple[str, ...]
  refused: bool

## Nodes

compare_a2l_files
req: R-A2L-CMP.1, R-A2L-CMP.2, R-A2L-CMP.3, R-A2L-CMP.4, R-A2L-CMP.5, R-A2L-CMP.6, R-A2L-CMP.7, R-A2L-CMP.8
in: Union[str, Path] raw_path_a; Union[str, Path] raw_path_b; Optional[Path] base_dir = None; int max_bytes = DEFAULT_A2L_MAX_BYTES; bool allow_same_file = False; Optional[Callable] resolver = None; Callable parser = parse_a2l_file
out: A2lCompareResult result
func: validates paths, `stat.S_ISREG`, `max_bytes`, and canonical same-file guard BEFORE invoking `parser`; catches parser exceptions and silent fatal parse failures (`0` tags/sections with errors); extracts tags + full `AXIS_PTS` symbols; diffs 19 attributes with `breaking > address > limits > meta` precedence; computes `addr_min`/`addr_max` using `isinstance(addr, int)`; diffs `COMPU_METHOD`, `RECORD_LAYOUT`, `COMPU_TAB`, and `MEMORY_SEGMENT` (via `extract_memory_segments`); surfaces duplicate names on both sides; zero logging.
module: s19_app/tui/services/a2l_compare_service.py
examples: (R-A2L-CMP.5/1) `ASAP2_Demo_V161.a2l` vs `ASAP2_Demo_V171.a2l` → 4 removed, 47 added, `ASAM.C.CURVE.STD_AXIS` in `limits`, `ASAM.C.AXIS_PTS.RESCALE` offset `+0x20`, `addr_min == 0`
examples: (R-A2L-CMP.8/1) oversized file > `max_bytes` → `refused=True`, parser spy `calls == 0`

_classify_a2l_symbol_diff
req: R-A2L-CMP.1, R-A2L-CMP.2, R-A2L-CMP.3, R-A2L-CMP.4
in: str name; Optional[dict] sym_a; Optional[dict] sym_b
out: A2lCompareRow row
func: normalizes all 19 attributes (with `COMPU_METHOD` unit fallback and canonical `axis_meta` formatting), populates 1:1 `attrs_a`/`attrs_b` (`{}` on absent side) and `changed_fields`, applies strict `breaking > address > limits > meta` precedence, and sets `kind = sym_b["section"]` when `section` changed.
module: s19_app/tui/services/a2l_compare_service.py
examples: (R-A2L-CMP.2/1) `axis_meta` + `address` change → `breaking`
examples: (R-A2L-CMP.3/1) address `0x810340 -> 0x810D40` → `address`, offset `+0xA00`

_extract_axis_pts_symbols
req: R-A2L-CMP.5
in: Sequence[dict] sections; Mapping[str, dict] compu_methods_by_name
out: List[dict] axis_symbols
func: recursively walks parsed sections for `AXIS_PTS`, quote-aware tokenizes `meta` + `lines` per ASAM grammar (`Name, LongIdentifier, Address, InputQuantity, Deposit, MaxDiff, Conversion, MaxAxisPoints, LowerLimit, UpperLimit`) plus body keywords (`BYTE_ORDER`, `DISPLAY_IDENTIFIER`, `PHYS_UNIT`/`UNIT`, `READ_ONLY`/`CALIBRATION_ACCESS`).
module: s19_app/tui/services/a2l_compare_service.py
examples: (R-A2L-CMP.5/1) V161→V171 `ASAM.C.AXIS_PTS.UBYTE_8` captures `InputQuantity` + limits delta

_diff_a2l_blocks
req: R-A2L-CMP.6
in: dict parsed_a; dict parsed_b
out: Tuple[A2lBlockDiffRow, ...] block_diffs
func: diffs `COMPU_METHOD`, `RECORD_LAYOUT`, `COMPU_TAB`, and `MEMORY_SEGMENT` (via frozen `extract_memory_segments`, guarding `block_name is None`) into sorted `added`/`removed`/`changed` rows.
module: s19_app/tui/services/a2l_compare_service.py
examples: (R-A2L-CMP.6/1) synthetic + V161/V171 pairs → `added`, `removed`, `changed` across all 4 block kinds

generate_a2l_diff_report
req: R-A2L-CMP.9, R-A2L-CMP.10, R-A2L-CMP.11
in: A2lCompareResult comparison; Optional[Path] project_dir = None; Optional[str] dest_input = None; Clock clock = _utc_now
out: ArtifactReportOutcome outcome
func: validates destination (catching OS/path errors) and non-refused result; writes complete Mode-A `md_safe`-escaped Markdown covering summary, all symbol rows with `changed_fields`, and all block diffs atomically with `-01..-99` non-overwrite suffix checking `exists() or is_symlink()`.
module: s19_app/tui/services/artifact_diff_report_service.py
examples: (R-A2L-CMP.9/1) 120 symbols written twice → complete base + `-01` files, 0 `.part`

generate_a2l_diff_report_html
req: R-A2L-CMP.9, R-A2L-CMP.10, R-A2L-CMP.11
in: A2lCompareResult comparison; Optional[Path] project_dir = None; Optional[str] dest_input = None; Clock clock = _utc_now
out: ArtifactReportOutcome outcome
func: writes self-contained Calm Dark HTML with `_esc` (`markdown_safety._normalise` + `html.escape`), zero `<script>`, zero external URLs, atomic non-overwriting write.
module: s19_app/tui/services/artifact_diff_report_service.py
examples: (R-A2L-CMP.11/1) hostile `<script>` + `\u202e`/`\u200b` in symbol name, description, unit, block line → escaped & normalized

list_a2l_diff_reports
req: R-A2L-CMP.9
in: Path directory
out: List[Path] paths
func: returns regular non-symlink `*-a2l-diff-report.md` files sorted newest-first with numeric `-NN` tie-breaking.
module: s19_app/tui/services/artifact_diff_report_service.py
examples: (R-A2L-CMP.9/1) same-second base + `-01` → `[-01, base]`

## Edges

compare_a2l_files ──▶ _extract_axis_pts_symbols
compare_a2l_files ──▶ _classify_a2l_symbol_diff
compare_a2l_files ──▶ _diff_a2l_blocks
generate_a2l_diff_report ──▶ format_signed_hex_offset
generate_a2l_diff_report_html ──▶ format_signed_hex_offset
