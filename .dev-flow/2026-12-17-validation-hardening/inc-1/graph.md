# s19_app validation hardening — increment 1 graph

## Nodes

sanitize_diagnostic_text
req: R-VH-001, R-VH-004, R-VH-009
in: str text, int max_len=256
out: str cleaned
func: strips 7-bit and 8-bit terminal escape sequences then control and bidi characters and caps length
examples: (T-1) text `'\x1b[31mS1\x1b]0;pwn\x07\u202e\u061cbad'` -> `'S1bad'`; (T-2) text `'A' * 300` max_len `256` -> len 256 ending `'...'`
module: s19_app/core.py

_compute_overlap_state
req: R-VH-006
in: list spans
out: dict overlap_state
func: detects overlapping valid byte addresses using O(R) monotonic fast path and O(R log R) interval sweep tracking up to 256 distinct values and 16 writer samples
examples: (T-3) monotonic non-overlapping spans -> `{}`; (T-4) 16 identical 0xAA spans plus 17th 0xBB span at 0x1000 -> writer_count 17 values `[0xAA, 0xBB]`
module: s19_app/core.py

SRecord.__init__
req: R-VH-001
in: str raw_line, int? line_number=None
out: None
func: strips ASCII whitespace only, enforces strict ASCII hex, S5-S9 zero payload, and S1-S3 address ceilings with sanitized ValueError, then checks checksum
examples: (T-5) raw_line `'S105-001AABB55'` -> raises ValueError; (T-6) raw_line `'S70600001000AA00'` -> raises ValueError; (T-7) raw_line `'S105FFFFAABB00'` -> raises ValueError; (T-8) raw_line `'S1051234AABB4F'` line_number `2` -> valid True line_number 2
module: s19_app/core.py

S19File._load
req: R-VH-001, R-VH-002, R-VH-003, R-VH-006, R-VH-007
in: None
out: None
func: reads S-record bytes stripping leading UTF-8 BOM, supports text-stream doubles, isolates invalid checksums from control state, computes interval overlaps, classifies trailing content, and logs bounded summaries
examples: (T-9) UTF-8 BOM + valid S1 + S9 -> valid memory populated and load_errors empty; (T-10) BOM-only file -> S19-EMPTY and S19-NO-TERMINATOR errors; (T-11) non-UTF-8 byte line before S9 -> Invalid UTF-8 error recorded without crash; (T-12) two S5 records -> S19_MULTIPLE_COUNT_RECORDS warning; (T-13) S1-prefixed trailing line vs 0xFF padding -> S19-AFTER-TERMINATOR error vs warning
module: s19_app/core.py

S19File.get_memory_map
req: R-VH-002
in: bool include_invalid=True
out: dict[int, int] mem_map
func: builds last-writer-wins address-to-byte map where valid records dominate invalid-checksum records and optionally excludes invalid-only bytes
examples: (T-14) valid S1 0x1000=0xAA then bad-checksum S1 0x1000=0xFF -> mem_map[0x1000] == 0xAA; (T-15) valid 0x1000 + invalid-only 0x2000 with include_invalid=False -> only 0x1000 present
module: s19_app/core.py

S19File.get_validated_memory_map
req: R-VH-002
in: None
out: dict[int, int] mem_map
func: returns strictly checksum-valid last-writer-wins address-to-byte map excluding corrupt-checksum records
examples: (T-16) valid S1 0x1000=0xAA + bad-checksum S1 0x2000=0xBB -> `{0x1000: 0xAA}`
module: s19_app/core.py

S19File.get_record_for_address
req: R-VH-002
in: int address
out: tuple[SRecord, int] located
func: locates the last valid data record covering address matching last-writer-wins semantics, falling back to last invalid data record
examples: (T-17) two valid S1 records writing 0x1000 (0x11 then 0x22) -> returns second record with offset 0; (T-18) uncovered address 0x9999 -> raises ValueError
module: s19_app/core.py

S19File.set_bytes_at
req: R-VH-002, R-VH-006
in: int address, list[int] byte_list
out: None
func: rejects patching overlapped or invalid-only addresses, writes bytes into covering valid records, recalculates checksums, and invalidates overlap caches
examples: (T-19) clean S1 at 0x1000 patched with `[0x42]` -> record data updated and checksum valid; (T-20) overlapped address 0x1000 -> raises ValueError
module: s19_app/core.py

S19File.set_string_at
req: R-VH-002, R-VH-006
in: int address, str text, str encoding='ascii'
out: None
func: encodes string and delegates to set_bytes_at preserving overlap, valid-coverage, and checksum invariants
examples: (T-21) clean S1 at 0x1000 patched with `'OK'` -> bytes `[0x4F, 0x4B]` written and checksum valid
module: s19_app/core.py

S19File.get_overlap_details
req: R-VH-006
in: None
out: list[dict] details
func: lazily formats and caches sorted ASD-STE100 overlap details over valid data records separating conflicting-byte ERRORs from identical-byte WARNINGs
examples: (T-22) lines 1 and 2 write 0xAA and 0xBB at 0x1000 -> kind 'conflict' severity 'error' code 'S19_OVERLAP_CONFLICT'; (T-23) lines 1 and 2 both write 0xAA at 0x1000 -> kind 'identical' severity 'warning' code 'S19_OVERLAP_IDENTICAL'
module: s19_app/core.py

S19File.get_conflict_overlap_addresses
req: R-VH-006
in: None
out: list[int] addrs
func: returns sorted addresses with conflicting valid byte overwrites
examples: (T-24) conflict at 0x1000 and identical at 0x1004 -> `[0x1000]`
module: s19_app/core.py

S19File.get_identical_overlap_addresses
req: R-VH-006
in: None
out: list[int] addrs
func: returns sorted addresses with identical valid byte overwrites only
examples: (T-25) conflict at 0x1000 and identical at 0x1004 -> `[0x1004]`
module: s19_app/core.py

S19File.get_overlap_addresses
req: R-VH-006
in: None
out: list[int] addrs
func: returns sorted union of all valid overlapped addresses
examples: (T-26) conflict at 0x1000 and identical at 0x1004 -> `[0x1000, 0x1004]`
module: s19_app/core.py

S19File.get_out_of_order_records
req: R-VH-007
in: None
out: list[dict] findings
func: detects non-monotonic start addresses across non-empty valid data records reporting exact 1-based file line numbers as INFO findings
examples: (T-27) S1 at 0x2000 line 2 then S1 at 0x1000 line 5 -> line_number 5 address 0x1000 prev_address 0x2000 code 'S19_NON_MONOTONIC'; (T-28) zero-length S1 at 0x0000 after 0x2000 -> `[]`
module: s19_app/core.py

S19File.get_warnings
req: R-VH-003, R-VH-006, R-VH-008
in: None
out: list[dict] warnings
func: returns fresh combined list of warning-tier notices including identical-byte overlaps, multiple counts, and trailing padding
examples: (T-29) identical overlap + trailing 0xFF padding -> 2 distinct warning dicts idempotent across repeated calls
module: s19_app/core.py

S19File.get_info_notices
req: R-VH-003, R-VH-007
in: None
out: list[dict] notices
func: returns fresh combined list of info-tier notices including non-monotonic records and S5 overflow unverifiable notices
examples: (T-30) non-monotonic S1 -> 1 info dict with code 'S19_NON_MONOTONIC'
module: s19_app/core.py

S19File.get_validation_findings
req: R-VH-006, R-VH-007, R-VH-008, R-VH-009
in: None
out: list[dict] findings
func: returns unified None-safe deterministically sorted 4-tier findings without duplicating checksum errors or trailing padding
examples: (T-31) file-level S19-NO-TERMINATOR (line_number None) + line-level conflict (line_number 2) -> sorted cleanly without TypeError
module: s19_app/core.py

S19File.validate_all
req: R-VH-008
in: bool strict=False
out: bool ok
func: returns overall file validity checking non-empty records, checksum validity, error-tier load errors, conflicting overlaps, and warning-tier findings under strict mode
examples: (T-32) clean or non-monotonic-only file -> True; (T-33) empty file or parse error or conflict overlap -> False; (T-34) identical-byte overwrite only -> True when strict=False, False when strict=True
module: s19_app/core.py

_resolve_hex_addresses
req: R-VH-004, R-VH-005
in: int address, int data_len, bool use_segment, int upper_address, int segment_base
out: tuple resolved
func: maps Intel HEX type 00 payload spans with modulo 64 KiB and 20-bit wrapping preventing 33-bit synthesis
examples: (T-35) upper_address `0xFFFF` address `0xFFF0` data_len `32` -> two spans under `0x100000000` with wrapped_16 True; (T-36) use_segment True segment_base `0xFFFF0` address `0x0010` data_len `4` -> byte0_addr `0x00000` with wrapped_20 True
module: s19_app/hexfile.py

IntelHexFile._load
req: R-VH-004, R-VH-005, R-VH-006, R-VH-007, R-HEX.10
in: None
out: None
func: parses binary Intel HEX lines validating fixed header hex before length, isolating bad checksums from control state, wrapping 64 KiB and 20-bit boundaries, computing interval overlaps, and classifying post-EOF lines
examples: (T-37) line `':01ZZ0000FE'` -> segment 'parse'; (T-38) bad-checksum type 04 record -> upper_address unchanged and error recorded; (T-39) type 01 with nonzero address 0x0004 -> HEX_NONZERO_CTRL_ADDR warning; (T-40) colon-prefixed trailing line vs 0xFF padding -> HEX-AFTER-EOF error vs warning
module: s19_app/hexfile.py

IntelHexFile.get_validated_memory_map
req: R-VH-004
in: None
out: dict[int, int] mem_map
func: returns strictly checksum-valid last-writer-wins address-to-byte map excluding corrupt-checksum type 00 records
examples: (T-41) valid 00 at 0x0010=0xAA + bad-checksum 00 at 0x0020=0xBB -> `{0x0010: 0xAA}`
module: s19_app/hexfile.py

IntelHexFile.get_overlap_details
req: R-VH-006
in: None
out: list[dict] details
func: lazily formats and caches sorted ASD-STE100 overlap details over valid type 00 data records separating conflicts from identical overwrites
examples: (T-42) conflicting bytes at 0x1000 -> kind 'conflict' severity 'error' code 'HEX_OVERLAP_CONFLICT'; (T-43) identical bytes at 0x1000 -> kind 'identical' severity 'warning' code 'HEX_OVERLAP_IDENTICAL'
module: s19_app/hexfile.py

IntelHexFile.get_conflict_overlap_addresses
req: R-VH-006
in: None
out: list[int] addrs
func: returns sorted addresses with conflicting valid byte overwrites in Intel HEX
examples: (T-44) conflict at 0x1000 and identical at 0x1004 -> `[0x1000]`
module: s19_app/hexfile.py

IntelHexFile.get_identical_overlap_addresses
req: R-VH-006
in: None
out: list[int] addrs
func: returns sorted addresses with identical valid byte overwrites only in Intel HEX
examples: (T-45) conflict at 0x1000 and identical at 0x1004 -> `[0x1004]`
module: s19_app/hexfile.py

IntelHexFile.get_overlap_addresses
req: R-VH-006
in: None
out: list[int] addrs
func: returns sorted union of all valid overlapped addresses in Intel HEX
examples: (T-46) conflict at 0x1000 and identical at 0x1004 -> `[0x1000, 0x1004]`
module: s19_app/hexfile.py

IntelHexFile.get_out_of_order_records
req: R-VH-007
in: None
out: list[dict] findings
func: detects non-monotonic resolved byte-0 addresses across non-empty valid type 00 records reporting exact 1-based file line numbers as INFO findings
examples: (T-47) valid 00 at 0x2000 line 2 then 0x1000 line 4 -> line_number 4 address 0x1000 prev_address 0x2000 code 'HEX_NON_MONOTONIC'; (T-48) zero-length 00 at 0x0000 -> `[]`
module: s19_app/hexfile.py

IntelHexFile.get_warnings
req: R-VH-005, R-VH-006, R-VH-008
in: None
out: list[dict] warnings
func: returns fresh combined list of warning-tier notices including wrap warnings, nonzero control address, identical overlaps, and trailing padding
examples: (T-49) HEX_64K_WRAP + HEX_OVERLAP_IDENTICAL -> 2 distinct warning dicts idempotent across calls
module: s19_app/hexfile.py

IntelHexFile.get_info_notices
req: R-VH-007
in: None
out: list[dict] notices
func: returns fresh combined list of info-tier notices including HEX_NON_MONOTONIC records
examples: (T-50) non-monotonic 00 record -> 1 info dict with code 'HEX_NON_MONOTONIC'
module: s19_app/hexfile.py

IntelHexFile.get_validation_findings
req: R-VH-006, R-VH-007, R-VH-008, R-VH-009
in: None
out: list[dict] findings
func: returns unified None-safe deterministically sorted 4-tier Intel HEX findings without duplicating checksum errors or trailing padding
examples: (T-51) HEX-NO-EOF (line_number None) + HEX_CHECKSUM (line_number 1) -> sorted cleanly without TypeError
module: s19_app/hexfile.py

IntelHexFile.validate_all
req: R-VH-008
in: bool strict=False
out: bool ok
func: returns overall Intel HEX file validity checking non-empty records, checksum validity, error-tier load errors, conflicting overlaps, and warning-tier findings under strict mode
examples: (T-52) clean or non-monotonic-only HEX -> True; (T-53) empty or missing EOF or conflict overlap -> False; (T-54) identical overwrite or 64K wrap only -> True when strict=False, False when strict=True
module: s19_app/hexfile.py

_load_firmware_for_verify
req: R-VH-009
in: str file_path
out: Union[S19File, IntelHexFile] firmware
func: verifies regular-file status non-blockingly across all extensions, routes explicit S19 and HEX extensions directly, and sniffs unknown extensions via bounded BOM-aware prefix read
examples: (T-55) corrupt `bad.s19` starting with `':'` -> routed to S19File; (T-56) BOM-prefixed extensionless HEX file -> routed to IntelHexFile; (T-61) POSIX FIFO `pipe.s19` or `pipe.hex` -> raises OSError immediately without hanging
module: s19_app/cli.py

build_parser
req: R-VH-009
in: None
out: argparse.ArgumentParser parser
func: builds CLI argument parser adding --strict flag on verify subcommand for S19 and Intel HEX files
examples: (T-57) parse_args(['verify', 'fw.hex', '--strict']) -> command 'verify' file 'fw.hex' strict True
module: s19_app/cli.py

dispatch
req: R-VH-009
in: argparse.Namespace args, argparse.ArgumentParser parser
out: int exit_code
func: dispatches CLI subcommands with verify reporting unified non-duplicated capped sanitized ASD-STE100 error, warning, and info output and returning exit code 0, 1, or 3
examples: (T-58) verify clean or non-monotonic S19/HEX -> exit_code 0; (T-59) verify syntax error, conflict overlap, or missing file -> exit_code 1; (T-60) verify identical-byte overwrite default -> exit_code 0, with --strict -> exit_code 3
module: s19_app/cli.py
