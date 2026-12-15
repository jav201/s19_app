# Requirements, S19 folio plugin, increment 1

## User stories

**US-FP1.** As an embedded engineer browsing firmware images in `folio`, I want a consistent multi-line query notation supporting plain ASCII, glob, regex, hex bytes with wildcards, hex memory addresses, and A2L labels, so that I can evaluate a file against a saved checklist of search terms in one pass.

**US-FP2.** As an embedded engineer inspecting S19 and Intel HEX files, I want fast bounded search across decoded contiguous flash memory crossing record boundaries plus a binned Flash Heatmap with hit and pin markers, so that I can locate strings, byte signatures, and overlaps without opening the full editor.

**US-FP3.** As an embedded engineer checking calibration addresses and A2L variables, I want nearby memory region snapshots with status cues and decoded A2L raw and physical values, so that I can cherry-pick the right firmware image before jumping into `s19tui`.

## Definitions

- **Design 1 query line:** one non-empty line in `[prefix:]pattern [# optional label]` form; prefixes are case-insensitive (`txt:` or `t:`, `glob:` or `g:`, `re:` or `r:`, `re!:` or `r!:`, `hex:` or `h:`, `addr:`, `a2l:` or `a:`); `0x` or `0X` is shorthand for `addr:`; any other non-comment line is plain ASCII `txt`.
- **Inline label separator:** for `hex:`, `addr:`, `0x`, and `a2l:`, the first `#` starts an optional label; for plain ASCII, `glob:`, `re:`, and `re!:`, the first whitespace-preceded `#` starts an optional label; explicit `txt:` or `t:` preserves `#` literally as part of the pattern.
- **Query caps:** `MAX_QUERY_TEXT_CHARS = 65536`, `MAX_QUERY_LINES = 200`, `MAX_REGEX_LEN = 256`, `MAX_GLOB_WILDCARD_SPAN = 64`, `MAX_HEX_PATTERN_BYTES = 128`, `MAX_LABEL_LEN = 64`.
- **Image and A2L caps:** `MAX_IMAGE_FILE_BYTES = 33554432` (32 MiB), `MAX_A2L_FILE_BYTES = 67108864` (64 MiB), `MAX_HITS_PER_RULE = 200`, `MAX_TOTAL_HITS = 1000`, `MAX_A2L_MATCHES_PER_RULE = 50`, `MAX_NEARBY_RADIUS = 256`, `DEFAULT_NEARBY_RADIUS = 32`, `MIN_HEATMAP_BINS = 8`, `MAX_HEATMAP_BINS = 256`, `MAX_TOP_ASCII_LEN = 64`.
- **Printable ASCII byte:** an integer byte value from `0x20` through `0x7E` inclusive.
- **Nearby region status:** `OVERLAP` when any byte in the target span belongs to the image overlap set, else `GAP` when any byte in the target span is absent from decoded memory, else `OK`.
- **Supported firmware extensions:** `.s19`, `.s28`, `.s37`, `.mot`, `.srec` (Motorola S-record) and `.hex`, `.ihex` (Intel HEX), matched case-insensitively.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-FPLG-001 | When parsing multi-line query text, the system shall skip blank lines and `#` full-line comments with 1-based source line numbers preserved on emitted rules. [US-FP1] | 4/4 cases | a mutant that drops line numbering or treats comments as search rules |
| R-FPLG-002 | When parsing a query line with no reserved prefix and no `0x` lead, the system shall emit a case-insensitive literal ASCII rule and split an optional whitespace-preceded `#` label. [US-FP1] | 4/4 cases | a mutant that fails to strip the inline label or sets case-sensitive mode |
| R-FPLG-003 | When parsing a query line prefixed with `txt:` or `t:`, the system shall preserve `#` characters and reserved prefix text inside the literal ASCII pattern without stripping them. [US-FP1] | 3/3 cases | a mutant that strips `#` inside explicit `t:` rules |
| R-FPLG-004 | When parsing a query line prefixed with `glob:` or `g:`, the system shall compile `?` as one printable ASCII byte and `*` as zero to 64 printable ASCII bytes matched case-insensitively. [US-FP1] | 4/4 cases | a mutant that lets `*` match arbitrary unbounded bytes across nulls |
| R-FPLG-005 | When parsing a query line prefixed with `re:`, `r:`, `re!:`, or `r!:`, the system shall compile a bounded regex rule that is case-insensitive for `re:` or `r:` and case-sensitive for `re!:` or `r!:`. [US-FP1] | 4/4 cases | a mutant that ignores the case-sensitivity flag on `r!:` |
| R-FPLG-006 | If a regex query exceeds 256 characters, has invalid syntax, or contains nested quantifiers or overlapping alternations under a quantifier, then the system shall reject that line with a structured syntax error without raising an unhandled exception. [US-FP1] | 5/5 hostile patterns | a mutant that accepts nested quantifier patterns like `(a+)+` |
| R-FPLG-007 | When parsing a query line prefixed with `hex:` or `h:`, the system shall decode space-separated or contiguous hex byte pairs and `??` single-byte wildcards up to 128 bytes. [US-FP1] | 4/4 cases | a mutant that rejects `??` wildcards or contiguous hex byte pairs |
| R-FPLG-008 | If a `hex:` or `h:` pattern is empty, has an odd nibble count, contains non-hex characters, contains only wildcards, or exceeds 128 bytes, then the system shall record a structured error on that line. [US-FP1] | 5/5 bad patterns | a mutant that accepts odd-length or all-wildcard hex rules |
| R-FPLG-009 | When parsing a query line prefixed with `addr:`, `0x`, or `0X`, the system shall parse an unsigned 32-bit hex memory address allowing underscores and optional `#` label. [US-FP1] | 4/4 cases | a mutant that rejects underscore separators or mishandles `0X` |
| R-FPLG-010 | If an `addr:` or `0x` address is malformed, negative, or exceeds `0xFFFFFFFF`, then the system shall record a structured error on that line. [US-FP1] | 4/4 bad addresses | a mutant that accepts addresses above `0xFFFFFFFF` |
| R-FPLG-011 | When parsing a query line prefixed with `a2l:` or `a:`, the system shall emit a case-insensitive A2L glob rule supporting `*` and `?` with an optional `#` label. [US-FP1] | 3/3 cases | a mutant that rejects glob wildcards in `a2l:` rules |
| R-FPLG-012 | If a query line after any prefix has an empty pattern or an explicit prefix has missing arguments, then the system shall record a structured error on that line without aborting other lines. [US-FP1] | 4/4 cases | a mutant that aborts parsing the whole query list on one empty rule |
| R-FPLG-013 | If raw query text exceeds 65536 characters or contains more than 200 non-empty non-comment lines, then the system shall truncate the input at the cap and emit a truncation warning diagnostic. [US-FP1] | 2/2 cap cases | a mutant that silently accepts unbounded query lines with no warning |
| R-FPLG-014 | When emitting parsed rule labels or diagnostics, the system shall strip ASCII control characters, ANSI escape sequences, and Unicode bidirectional override characters and cap label length at 64 characters. [US-FP1] | 4/4 hostile labels | a mutant that leaves ANSI escape sequences inside parsed labels |
| R-FPLG-015 | The system shall provide a canonical notation guide table and a single-row inline cheat strip covering all seven Design 1 query kinds (`txt`, `glob`, `re`, `re!`, `hex`, `addr`, `a2l`) plus comments and inline labels. [US-FP1] | 7/7 query kinds | a mutant that omits `a2l:` or `hex:` from the notation guide or cheat strip |
| R-FPLG-016 | When loading a Motorola S19 family file (`.s19`, `.s28`, `.s37`, `.mot`, `.srec`), the system shall build a read-only image snapshot containing format, record count, load error count, out-of-order count, contiguous half-open memory ranges, overlap addresses, and decoded contiguous byte runs without mutating the source file. [US-FP2] | 4/4 fields | a mutant that drops overlap addresses or mutates contiguous range endpoints |
| R-FPLG-017 | When loading an Intel HEX file (`.hex`, `.ihex`), the system shall build a read-only image snapshot including record count, load error count, contiguous half-open memory ranges, overlap addresses derived from record write order, and decoded contiguous byte runs. [US-FP2] | 4/4 fields | a mutant that reports zero overlap addresses on overlapping Intel HEX data records |
| R-FPLG-018 | If the target image path is missing, is not a regular file, exceeds 32 MiB, is unreadable, or has an unsupported extension, then the system shall return a structured load error without raising an unhandled exception. [US-FP2] | 5/5 hostile paths | a mutant that allows files above the 32 MiB limit or raises an uncaught OS error |
| R-FPLG-019 | When running ASCII literal, glob, or regex rules against an image snapshot, the system shall search across decoded contiguous byte runs crossing record boundaries and never match across memory gaps. [US-FP2] | 4/4 search modes | a mutant that bridges a gap between non-adjacent segments as one match |
| R-FPLG-020 | When running `hex:` byte rules with optional `??` wildcards against an image snapshot, the system shall match across decoded contiguous byte runs crossing record boundaries and never bridge memory gaps. [US-FP2] | 3/3 cases | a mutant that matches a hex pattern across a memory gap or ignores `??` |
| R-FPLG-021 | If a search rule produces more than 200 hits or the full query run produces more than 1000 hits, then the system shall stop collecting further hits at the cap and mark the rule or run truncated. [US-FP2] | 2/2 cap cases | a mutant that clears the truncated flag when hitting the cap |
| R-FPLG-022 | When building Flash Heatmap bins for a non-empty image snapshot, the system shall partition the span from minimum address to maximum address into `width` clamped to 8..256 bins recording byte coverage density, hit counts, pinned address counts, and overlap flags. [US-FP2] | 4/4 metrics | a mutant that omits pinned address counts or overlap flags from heatmap bins |
| R-FPLG-023 | If an image snapshot contains zero decoded bytes, then the system shall return an empty heatmap bin list and zero search hits without dividing by zero. [US-FP2] | 2/2 empty cases | a mutant that divides by zero on an empty image snapshot |
| R-FPLG-024 | When extracting top ASCII strings from an image snapshot, the system shall return up to the requested limit of printable runs meeting the minimum length capped at 64 characters each in deterministic order. [US-FP2] | 3/3 cases | a mutant that emits strings shorter than minimum length or above the length cap |
| R-FPLG-025 | When extracting a nearby region around a target address and byte length, the system shall clamp radius to 0..256 bytes, align the window to 16-byte rows, mark target and overlap bytes, attach per-byte hex style tokens, and classify status as `OVERLAP`, `GAP`, or `OK`. [US-FP3] | 4/4 statuses and alignment | a mutant that reports `OK` instead of `OVERLAP` or `GAP` on overlapping or missing target bytes |
| R-FPLG-026 | When an `addr:` or `0x` rule is evaluated, the system shall pin the target address for the heatmap and emit one nearby region card labeled with the rule label or formatted hex address. [US-FP3] | 2/2 cases | a mutant that omits the heatmap pin or nearby region card for an `addr:` rule |
| R-FPLG-027 | When loading an `.a2l` file for inspection, the system shall parse symbols via the read-only A2L parser and cache layer and enrich matched tags against the image memory map. [US-FP3] | 3/3 cases | a mutant that skips memory enrichment on loaded A2L tags |
| R-FPLG-028 | If an `.a2l` path is missing, is not a regular file, exceeds 64 MiB, or fails to read, then the system shall return a structured A2L load error without raising an unhandled exception. [US-FP3] | 4/4 hostile paths | a mutant that raises an uncaught error on a missing or oversized A2L file |
| R-FPLG-029 | When an `a2l:` rule is evaluated with an attached A2L index, the system shall match tag names case-insensitively by glob capped at 50 matches per rule, pin each valid address on the heatmap, and emit one nearby region card per resolved tag carrying raw value, physical value, unit, decode type, and out-of-limits or overlap cues. [US-FP3] | 4/4 fields | a mutant that drops physical value or exceeds the 50-match cap per A2L rule |
| R-FPLG-030 | If an `a2l:` rule is evaluated with no attached A2L index, then the system shall emit a `NO_A2L` rule diagnostic and continue evaluating all other rules cleanly. [US-FP3] | 2/2 cases | a mutant that crashes or aborts other rules on an `a2l:` line with no A2L attached |
| R-FPLG-031 | When evaluating a query run containing valid rules and syntax-error rules together, the system shall execute every valid rule deterministically and return per-line diagnostics, hit counts, heatmap bins, and nearby regions in one immutable result object. [US-FP1, US-FP2, US-FP3] | 3/3 invariants | a mutant that drops valid rule hits when an unrelated line has a syntax error |

## Slice

| Function | File | Requirements |
|---|---|---|
| parse_query_lines | s19_app/folio_plugin/query.py | R-FPLG-001, R-FPLG-002, R-FPLG-003, R-FPLG-004, R-FPLG-005, R-FPLG-006, R-FPLG-007, R-FPLG-008, R-FPLG-009, R-FPLG-010, R-FPLG-011, R-FPLG-012, R-FPLG-013, R-FPLG-014 |
| check_regex_safety | s19_app/folio_plugin/query.py | R-FPLG-006 |
| sanitize_query_label | s19_app/folio_plugin/query.py | R-FPLG-014 |
| build_notation_guide | s19_app/folio_plugin/query.py | R-FPLG-015 |
| inline_notation_strip | s19_app/folio_plugin/query.py | R-FPLG-015 |
| load_image_snapshot | s19_app/folio_plugin/engine.py | R-FPLG-016, R-FPLG-017, R-FPLG-018, R-FPLG-023 |
| load_a2l_index | s19_app/folio_plugin/engine.py | R-FPLG-027, R-FPLG-028 |
| extract_top_ascii | s19_app/folio_plugin/engine.py | R-FPLG-024 |
| extract_nearby_region | s19_app/folio_plugin/engine.py | R-FPLG-025 |
| build_heatmap_bins | s19_app/folio_plugin/engine.py | R-FPLG-022, R-FPLG-023 |
| run_query_list | s19_app/folio_plugin/engine.py | R-FPLG-019, R-FPLG-020, R-FPLG-021, R-FPLG-022, R-FPLG-023, R-FPLG-025, R-FPLG-026, R-FPLG-029, R-FPLG-030, R-FPLG-031 |
