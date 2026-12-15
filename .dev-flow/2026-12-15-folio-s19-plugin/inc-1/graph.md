# S19 folio plugin inc-1 graph

## Nodes

sanitize_query_label
req: R-FPLG-014
in: str raw; int max_len
out: str
func: strips CWE-150 ANSI/OSC/DCS/CSI escape sequences, C0/C1 controls, and Unicode bidirectional override/isolate marks, collapses line breaks to single spaces, strips outer whitespace, and truncates to max(0, max_len)
module: s19_app/folio_plugin/query.py
examples: (T-1) `sanitize_query_label("SW\x1b]52;c;YQ==\x07\x1b[31m\u202e PN", max_len=64)` -> `"SW PN"`

check_regex_safety
req: R-FPLG-006
in: str pattern
out: str?
func: inspects a regex string before compilation, rejecting patterns longer than MAX_REGEX_LEN, invalid regex syntax, backreferences, lookarounds with quantifiers, nested quantifiers such as `(a+)+` or `(.*a){20}`, and quantified overlapping alternations; returns None when safe or a sanitized error reason
module: s19_app/folio_plugin/query.py
examples: (T-2) `check_regex_safety("(a+)+")` -> non-None error reason; `check_regex_safety("PN[0-9]{4}")` -> `None`

parse_query_lines
req: R-FPLG-001, R-FPLG-002, R-FPLG-003, R-FPLG-004, R-FPLG-005, R-FPLG-006, R-FPLG-007, R-FPLG-008, R-FPLG-009, R-FPLG-010, R-FPLG-011, R-FPLG-012, R-FPLG-013, R-FPLG-014
in: str text
out: QuerySpec
func: parses Design 1 multi-line query text under char/line caps, ignoring blank and `#` comment lines while keeping 1-based line numbers, dispatching prefixes (`txt:`/`t:`, `glob:`/`g:`, `re:`/`r:`, `re!:`/`r!:`, `hex:`/`h:`, `addr:`/`0x`/`0X`, `a2l:`/`a:`, default `txt`), splitting inline `#` labels outside explicit `txt:`/`t:`, compiling bounded printable-ASCII glob and ReDoS-guarded regex patterns, decoding hex bytes with `??` wildcards, validating 32-bit addresses, and recording per-line structured errors without aborting valid lines
module: s19_app/folio_plugin/query.py
examples: (T-3) multi-line query with `# comment`, `part_number # PN`, `t:A #1`, `g:PN6??5*`, `r!:PL/s`, `h:1A ?? 20`, `0x8008_0000 # cal`, `a:Eng_*` -> `QuerySpec` with 7 valid rules preserving line numbers and 0 errors

build_notation_guide
req: R-FPLG-015
in: none
out: tuple[NotationHint,...]
func: returns the canonical ordered tuple of NotationHint rows documenting all seven Design 1 query kinds (`txt`, `glob`, `re`, `re!`, `hex`, `addr`, `a2l`) plus comments and inline `# label` syntax with concrete firmware examples
module: s19_app/folio_plugin/query.py
examples: (T-4) `build_notation_guide()` -> tuple containing entries for `txt`, `glob`, `re`, `re!`, `hex`, `addr`, `a2l`, `comment`, and `label`

inline_notation_strip
req: R-FPLG-015
in: none
out: str
func: builds the compact single-row inline notation cheat strip summarizing all seven Design 1 query forms (`txt`, `g:`, `r:`/`r!:`, `h:`, `0x`, `a:`), inline `# label`, and `? Guide`
module: s19_app/folio_plugin/query.py
examples: (T-5) `inline_notation_strip()` -> single-line string containing `t:`, `g:`, `r:`, `r!:`, `h:`, `0x`, `a:`, `#`, and `?`

load_image_snapshot
req: R-FPLG-016, R-FPLG-017, R-FPLG-018, R-FPLG-023
in: Path path; int max_bytes
out: ImageLoadResult
func: validates via lstat/stat that path exists, is a regular file within max_bytes, and has a supported S19/HEX extension; loads read-only via `S19File` or `IntelHexFile`, computes Intel HEX overlap addresses from record write order, materializes read-only `MappingProxyType` mem_map, sorted contiguous `ContiguousRun` byte buffers, `SegmentInfo` occupancy/overlap summaries, and up to 16 head_sample pairs; returns structured error on any hostile or unreadable path
module: s19_app/folio_plugin/engine.py
examples: (T-6) valid `.s19` with overlap -> `ImageLoadResult(snapshot=ImageSnapshot(format_name="S19", overlap_addresses=...), error=None)`; missing or `>32 MiB` file -> `ImageLoadResult(snapshot=None, error=...)`

load_a2l_index
req: R-FPLG-027, R-FPLG-028
in: Path a2l_path; ImageSnapshot snapshot; int max_bytes
out: A2LLoadResult
func: validates regular file and `<= max_bytes` cap for a2l_path, reads through `s19_app.tui.a2l_cache` and `parse_a2l_file`, enriches tags against `snapshot.mem_map` via `enrich_a2l_tags_with_values`, sanitizes strings into immutable sorted `A2LEnrichedTag` entries, and returns structured error without raising on missing, non-regular, oversized, or unreadable files
module: s19_app/folio_plugin/engine.py
examples: (T-7) valid `.a2l` + matching S19 snapshot -> `A2LLoadResult(index=A2LIndex(tags=...), error=None)`; missing `.a2l` -> `A2LLoadResult(index=None, error=...)`

extract_top_ascii
req: R-FPLG-024
in: ImageSnapshot snapshot; int min_len; int limit
out: tuple[TopAsciiString,...]
func: scans contiguous decoded byte runs for printable ASCII sequences of length `>= min_len`, caps each text at `MAX_TOP_ASCII_LEN`, ranks deterministically by `(alphanumeric_score, length, -address)`, and returns up to `limit` unique-address `TopAsciiString` entries
module: s19_app/folio_plugin/engine.py
examples: (T-8) snapshot containing `b"BOOT_VER_2026"` at `0x1000` -> `(TopAsciiString(address=0x1000, text="BOOT_VER_2026", length=13),)`

extract_nearby_region
req: R-FPLG-025
in: ImageSnapshot snapshot; int target_addr; int target_len; int radius; int rule_line; str source_kind; str label; A2LEnrichedTag? a2l_symbol
out: NearbyRegion
func: clamps radius to `0..MAX_NEARBY_RADIUS` and target_len to `>= 1`, aligns `[target_addr - radius, target_addr + target_len + radius)` to 16-byte row boundaries within `0..0xFFFFFFFF`, attaches `NearbyByte` cells with `hexview._hex_byte_style` styles and target/overlap markers, and classifies status as `OVERLAP`, `GAP`, or `OK`
module: s19_app/folio_plugin/engine.py
examples: (T-9) target `0x8008` in contiguous range with no overlap -> `NearbyRegion(status="OK", window_start=0x7FE0, ...)`

build_heatmap_bins
req: R-FPLG-022, R-FPLG-023
in: ImageSnapshot snapshot; Sequence[SearchHit] hits; Sequence[int] pinned_addresses; int width
out: tuple[HeatmapBin,...]
func: returns empty tuple for zero-byte snapshots; otherwise partitions `[min_addr, max_addr]` into `width` clamped to `8..256` half-open bins accumulating byte coverage density, hit_count, pin_count, and has_overlap per bin using sorted ranges and binary mapping
module: s19_app/folio_plugin/engine.py
examples: (T-10) non-empty snapshot with 1 hit and 1 pin at `width=16` -> 16 `HeatmapBin` entries with non-zero density, `sum(hit_count)==1`, `sum(pin_count)==1`

run_query_list
req: R-FPLG-019, R-FPLG-020, R-FPLG-021, R-FPLG-022, R-FPLG-023, R-FPLG-025, R-FPLG-026, R-FPLG-029, R-FPLG-030, R-FPLG-031
in: ImageSnapshot snapshot; QuerySpec query_spec; A2LIndex? a2l_index; int radius; int heatmap_width; int max_hits_per_rule; int max_total_hits
out: QueryRunResult
func: evaluates every line of `query_spec` in order without aborting on syntax errors or missing A2L; executes bounded cross-record ASCII, glob, regex, and hex searches over `contiguous_runs` respecting per-rule and total hit caps, resolves `addr:` pins and `a2l:` glob matches (capped at 50 per rule, emitting `NO_A2L` when `a2l_index` is None) into `NearbyRegion` cards, builds Flash Heatmap bins, and returns one immutable `QueryRunResult`
module: s19_app/folio_plugin/engine.py
examples: (T-11) mixed query with syntax error + `txt` hit + `hex` wildcard hit + `0x8000` pin + `a:Cal_*` without A2L -> valid hits and nearby card emitted alongside `SYNTAX_ERROR` and `NO_A2L` rule summaries

## Edges

parse_query_lines ──▶ check_regex_safety
parse_query_lines ──▶ sanitize_query_label
run_query_list ──▶ extract_nearby_region
run_query_list ──▶ build_heatmap_bins
