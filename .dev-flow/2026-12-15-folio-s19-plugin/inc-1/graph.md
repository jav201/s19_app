# S19 folio plugin inc-1 graph

## Nodes

sanitize_query_label
req: R-FPLG-014
in: str raw; int max_len
out: str
func: strips CWE-150 ANSI/OSC/DCS/SOS/PM/APC/CSI/ESC sequences, C0/C1 controls, and Unicode bidirectional override/isolate marks, collapses line breaks to single spaces, strips outer whitespace, and truncates to max(0, max_len)
module: s19_app/folio_plugin/query.py
examples: (T-1) `sanitize_query_label("SW\x1b]52;c;YQ==\x07\x1b[31m\u202e PN", max_len=64)` -> `"SW PN"`

check_regex_safety
req: R-FPLG-006
in: str pattern
out: str?
func: validates printable-ASCII-only regex of length `<= MAX_REGEX_LEN` by parsing its AST via `re._parser.parse`; rejects invalid syntax, verbose `(?x)` flag, backreferences, lookarounds, conditional groups, nested quantifiers (including fixed nested multipliers), quantified alternations (`BRANCH` under repeat or parenthesized `|` followed by quantifier ignoring `(?#...)`), repeat counts `> MAX_REGEX_REPEAT` (64), branches with more than 1 wide variable quantifier (unbounded or span `> 16`), branches with more than 4 variable choices (counting both variable quantifiers and sequential `BRANCH` nodes), and branches whose multiplicative choice product exceeds `MAX_REGEX_CHOICE_PRODUCT` (512) or `MAX_REGEX_WIDE_CHOICE_PRODUCT` (4) when a wide quantifier is present; returns None when safe or a sanitized error reason
module: s19_app/folio_plugin/query.py
examples: (T-2) `check_regex_safety("(a+)+")` -> non-None; `check_regex_safety("(a|)"*10)` -> non-None; `check_regex_safety(".*.{0,16}.{0,16}b")` -> non-None; `check_regex_safety("PN[0-9]{4}")` -> `None`

parse_query_lines
req: R-FPLG-001, R-FPLG-002, R-FPLG-003, R-FPLG-004, R-FPLG-005, R-FPLG-006, R-FPLG-007, R-FPLG-008, R-FPLG-009, R-FPLG-010, R-FPLG-011, R-FPLG-012, R-FPLG-013, R-FPLG-014
in: str text
out: QuerySpec
func: splits raw query text strictly on `\r\n|\r|\n` under char/line caps, skips blank and `#` comment lines preserving 1-based line numbers, dispatches Design 1 prefixes (`txt:`/`t:`, `glob:`/`g:`, `re:`/`r:`, `re!:`/`r!:`, `hex:`/`h:`, `addr:`/`0x`/`0X`, `a2l:`/`a:`, default `txt`), splits inline `#` labels before leading-space strip outside explicit `txt:`/`t:`, rejects non-printable-ASCII in `txt`/`glob`/`re`, compiles `glob` into collapsed literal/`?` `glob_segments` capped at 128 chars and 8 stars rejecting `*`-only globs, compiles AST-checked ASCII `re`/`re!`, validates per-token even-length `hex` with `??` wildcards, validates strict unsigned 32-bit `addr`, and records per-line structured errors without aborting valid lines
module: s19_app/folio_plugin/query.py
examples: (T-3) multi-line query with `# comment`, `part_number # PN`, `t:A #1`, `g:PN6??5**`, `r!:PL/s`, `h:1A ?? 20`, `0x8008_0000 # cal`, `a:Eng_*` -> `QuerySpec` with 7 valid rules preserving line numbers and 0 errors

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
req: R-FPLG-014, R-FPLG-016, R-FPLG-017, R-FPLG-018, R-FPLG-023
in: Path path; int max_bytes
out: ImageLoadResult
func: opens path with `O_RDONLY | O_NONBLOCK | O_NOFOLLOW` to refuse symlinks and FIFO hangs, verifies regular file and `<= max_bytes` via `fstat` and post-parse identity check (reading `/proc/self/fd/{fd}` on Linux when available), verifies supported extension, parses read-only via `S19File` or `IntelHexFile` catching `(OSError, UnicodeDecodeError, ValueError)`, replays Intel HEX `0x02`/`0x04`/`0x00`/`0x01` records identically to `IntelHexFile` for overlap detection, counts valid records, checksum errors, and integrity notices, sanitizes error samples, builds read-only `MappingProxyType` mem_map, sorted contiguous `ContiguousRun` buffers, `SegmentInfo` share ratios (`byte_count / total_bytes`), and up to 16 head_sample pairs
module: s19_app/folio_plugin/engine.py
examples: (T-6) valid `.s19` with overlap -> `ImageLoadResult(snapshot=ImageSnapshot(format_name="S19", valid_record_count=..., overlap_addresses=...), error=None)`; symlink, FIFO, binary UTF-8 error, or `>32 MiB` file -> `ImageLoadResult(snapshot=None, error=...)`

load_a2l_index
req: R-FPLG-014, R-FPLG-027, R-FPLG-028
in: Path a2l_path; ImageSnapshot snapshot; int max_bytes
out: A2LLoadResult
func: refuses symlinks, non-regular files, and files `> max_bytes` via `O_NOFOLLOW`/`O_NONBLOCK` + `fstat` + post-parse identity check; lazily imports `s19_app.tui.a2l*` modules, performs read-only `a2l_cache.read_entry` lookup rebuilding `record_layouts_by_name`, `compu_methods_by_name`, and `compu_tabs_by_name` from `sections` on cache hit (degrading any cache `OSError` or miss to `parse_a2l_file` without writing to disk), enriches tags via `enrich_a2l_tags_with_values`, computes true `overlap_conflict` via binary search over `snapshot.overlap_addresses`, normalizes `unit` (`unit` or `compu_method_unit`) and `byte_size` (`None -> 0`), and sanitizes every text field into immutable sorted `A2LEnrichedTag` entries
module: s19_app/folio_plugin/engine.py
examples: (T-7) valid `.a2l` + matching S19 snapshot -> `A2LLoadResult(index=A2LIndex(tags=...), error=None)`; missing or symlink `.a2l` -> `A2LLoadResult(index=None, error=...)`

extract_top_ascii
req: R-FPLG-014, R-FPLG-024
in: ImageSnapshot snapshot; int min_len; int limit
out: tuple[TopAsciiString,...]
func: clamps `min_len >= 1` and `limit >= 0`, scans contiguous decoded byte runs for printable ASCII sequences of length `>= min_len`, caps each text at `MAX_TOP_ASCII_LEN` with `length == len(text)`, selects top `limit` entries via `heapq.nlargest` keyed deterministically by `(alphanumeric_score, length, -address)`, and returns sanitized `TopAsciiString` entries
module: s19_app/folio_plugin/engine.py
examples: (T-8) snapshot containing `b"BOOT_VER_2026"` at `0x1000` -> `(TopAsciiString(address=0x1000, text="BOOT_VER_2026", length=13),)`

extract_nearby_region
req: R-FPLG-025
in: ImageSnapshot snapshot; int target_addr; int target_len; int radius; int rule_line; NearbySourceKind source_kind; str label; A2LEnrichedTag? a2l_symbol
out: NearbyRegion
func: clamps radius to `0..MAX_NEARBY_RADIUS` and `target_len >= 1`; classifies full-span `[target_addr, target_addr + target_len)` status (`OVERLAP` via sorted-overlap bisect, `GAP` via `range_in_sorted_ranges` or out-of-32-bit address, else `OK`); aligns `[target_addr - radius, target_addr + min(target_len, MAX_NEARBY_TARGET_DISPLAY_BYTES) + radius)` to 16-byte boundaries within `0..0x100000000` (empty cells when `target_addr` outside 32-bit space); attaches `NearbyByte` cells with safe `hexview._hex_byte_style` (never called on `None`) and theme-neutral `byte_class`
module: s19_app/folio_plugin/engine.py
examples: (T-9) target `0x8008` in contiguous range with no overlap -> `NearbyRegion(status="OK", window_start=0x7FE0, ...)`; target `0xFFFFFFFF` -> `window_end == 0x100000000`

build_heatmap_bins
req: R-FPLG-022, R-FPLG-023
in: ImageSnapshot snapshot; Sequence[SearchHit] hits; Sequence[int] pinned_addresses; int width
out: tuple[HeatmapBin,...]
func: returns empty tuple for zero-byte snapshots; partitions `[min_addr, max_addr]` into `width` clamped to `8..256` half-open proportional bins using `bisect_right` on bin end boundaries so bytes, hits, in-range pins, and overlaps always map to the exact containing bin even for single-byte images, ignoring out-of-range pins cleanly during binning
module: s19_app/folio_plugin/engine.py
examples: (T-10) single-byte snapshot at `0x8000` with 1 hit and 1 pin at `width=16` -> 16 `HeatmapBin` entries with byte, hit, and pin in the exact same non-empty bin

run_query_list
req: R-FPLG-014, R-FPLG-019, R-FPLG-020, R-FPLG-021, R-FPLG-022, R-FPLG-023, R-FPLG-025, R-FPLG-026, R-FPLG-029, R-FPLG-030, R-FPLG-031
in: ImageSnapshot snapshot; QuerySpec query_spec; A2LIndex? a2l_index; int radius; int heatmap_width; int max_hits_per_rule; int max_total_hits; int max_total_regions
out: QueryRunResult
func: evaluates every line of `query_spec` in order without aborting on syntax errors or missing A2L; executes cross-record ASCII literal, linear non-backtracking glob, bounded-window printable-run regex (skipping zero-length matches, capping `matched_bytes` at 128), and `hex` wildcard searches setting `truncated` only when a hit beyond the cap is dropped; always continues evaluating `addr:` and `a2l:` rules even after hit saturation, capping A2L matches at 50 per rule and total nearby regions at `max_total_regions` (200), building Flash Heatmap bins, and sanitizing all hit previews
module: s19_app/folio_plugin/engine.py
examples: (T-11) mixed query with syntax error + `txt` hit + `hex` wildcard hit + `0x8000` pin + `a:Cal_*` without A2L -> valid hits and nearby card emitted alongside `SYNTAX_ERROR` and `NO_A2L` rule summaries

## Edges

parse_query_lines ──▶ check_regex_safety
parse_query_lines ──▶ sanitize_query_label
load_image_snapshot ──▶ sanitize_query_label
load_a2l_index ──▶ sanitize_query_label
extract_top_ascii ──▶ sanitize_query_label
run_query_list ──▶ sanitize_query_label
run_query_list ──▶ extract_nearby_region
run_query_list ──▶ build_heatmap_bins
