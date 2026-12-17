# s19_app validation hardening — increment 1 graph

## Nodes

SRecord.__init__
req: R-VH-001
in: str raw_line, int? line_number=None
out: None
func: validates strict ASCII hex fields, S5-S9 zero payload, and S1/S2/S3 address ceilings then checks one's-complement checksum
examples: (T-1) raw_line `'S105-001AA55'` -> raises ValueError; (T-2) raw_line `'S70600001000AA00'` -> raises ValueError; (T-3) raw_line `'S105FFFFAABB00'` -> raises ValueError; (T-4) raw_line `'S1051234AABB74'` line_number `2` -> valid True line_number 2
module: s19_app/core.py

S19File._load
req: R-VH-001, R-VH-002, R-VH-003, R-VH-006, R-VH-007
in: None
out: None
func: reads binary S-record lines stripping UTF-8 BOM, isolates invalid checksums from validated memory and control state, classifies overlaps and trailing content, and logs summaries
examples: (T-5) UTF-8 BOM + valid S1 + S9 -> valid_memory populated and load_errors empty; (T-6) non-UTF-8 byte line before S9 -> Invalid UTF-8 error recorded without crash; (T-7) bad-checksum S3 over valid address -> valid byte preserved and error recorded; (T-8) two S5 records -> S19_MULTIPLE_COUNT_RECORDS warning; (T-9) S1-prefixed trailing line vs 0xFF padding -> S19-AFTER-TERMINATOR error vs warning
module: s19_app/core.py

S19File.get_memory_map
req: R-VH-002
in: bool include_invalid=True
out: dict[int, int] mem_map
func: builds last-writer-wins address-to-byte map where valid records dominate invalid-checksum records and optionally excludes invalid-only bytes
examples: (T-10) valid S1 0x1000=0xAA then bad-checksum S1 0x1000=0xFF -> mem_map[0x1000] == 0xAA; (T-11) valid 0x1000 + invalid-only 0x2000 with include_invalid=False -> only 0x1000 present
module: s19_app/core.py

S19File.get_validated_memory_map
req: R-VH-002
in: None
out: dict[int, int] mem_map
func: returns strictly checksum-valid last-writer-wins address-to-byte map excluding corrupt-checksum records
examples: (T-12) valid S1 0x1000=0xAA + bad-checksum S1 0x2000=0xBB -> {0x1000: 0xAA}
module: s19_app/core.py

S19File.get_record_for_address
req: R-VH-002
in: int address
out: tuple[SRecord, int] located
func: locates the last valid data record covering address matching last-writer-wins memory map semantics, falling back to last invalid data record
examples: (T-13) two valid S1 records writing 0x1000 (0x11 then 0x22) -> returns second record with offset 0; (T-14) uncovered address 0x9999 -> raises ValueError
module: s19_app/core.py

S19File.get_overlap_details
req: R-VH-006
in: None
out: list[dict] details
func: returns sorted per-address overlap details over valid data records separating conflicting-byte ERRORs from identical-byte WARNINGs with ASD-STE100 messages
examples: (T-15) lines 1 and 2 write 0xAA and 0xBB at 0x1000 -> kind 'conflict' severity 'error' code 'S19_OVERLAP_CONFLICT'; (T-16) lines 1 and 2 both write 0xAA at 0x1000 -> kind 'identical' severity 'warning' code 'S19_OVERLAP_IDENTICAL'
module: s19_app/core.py

S19File.get_out_of_order_records
req: R-VH-007
in: None
out: list[dict] findings
func: detects non-monotonic start addresses across non-empty valid data records reporting exact 1-based file line numbers as INFO findings
examples: (T-17) S1 at 0x2000 line 2 then S1 at 0x1000 line 5 -> line_number 5 address 0x1000 prev_address 0x2000 code 'S19_NON_MONOTONIC'; (T-18) zero-length S1 at 0x0000 after 0x2000 -> empty list
module: s19_app/core.py

S19File.validate_all
req: R-VH-008
in: bool strict=False
out: bool ok
func: returns overall file validity checking non-empty records, checksum validity, error-tier load errors, conflicting overlaps, and warning-tier findings under strict mode
examples: (T-19) clean or non-monotonic-only file -> True; (T-20) empty file or parse error or conflict overlap -> False; (T-21) identical-byte overwrite only -> True when strict=False, False when strict=True
module: s19_app/core.py

IntelHexFile._load
req: R-VH-004, R-VH-005, R-VH-006, R-VH-007, R-HEX.10
in: None
out: None
func: parses binary Intel HEX lines with strict ASCII hex and control-length checks, protects memory and base state from bad checksums, wraps 64 KiB and 20-bit boundaries with warnings, and classifies overlaps and trailing lines
examples: (T-22) bad-checksum type 04 record -> upper_address unchanged and error recorded; (T-23) type 02 base 0x10000 + offset 0xFFF0 len 32 -> wraps to 0x1FFF0..0x1FFFF and 0x10000..0x1000F with HEX_64K_WRAP warning; (T-24) type 01 with nonzero address 0x0004 -> HEX_NONZERO_CTRL_ADDR warning; (T-25) colon-prefixed trailing line vs 0xFF padding -> HEX-AFTER-EOF error vs warning
module: s19_app/hexfile.py

IntelHexFile.get_validated_memory_map
req: R-VH-004
in: None
out: dict[int, int] mem_map
func: returns strictly checksum-valid last-writer-wins address-to-byte map excluding corrupt-checksum type 00 records
examples: (T-26) valid 00 at 0x0010=0xAA + bad-checksum 00 at 0x0020=0xBB -> {0x0010: 0xAA}
module: s19_app/hexfile.py

IntelHexFile.get_overlap_details
req: R-VH-006
in: None
out: list[dict] details
func: returns sorted per-address overlap details over valid type 00 data records separating conflicting-byte ERRORs from identical-byte WARNINGs with ASD-STE100 messages
examples: (T-27) conflicting bytes at 0x1000 -> kind 'conflict' severity 'error' code 'HEX_OVERLAP_CONFLICT'; (T-28) identical bytes at 0x1000 -> kind 'identical' severity 'warning' code 'HEX_OVERLAP_IDENTICAL'
module: s19_app/hexfile.py

IntelHexFile.get_out_of_order_records
req: R-VH-007
in: None
out: list[dict] findings
func: detects non-monotonic resolved start addresses across non-empty valid type 00 records reporting exact 1-based file line numbers as INFO findings
examples: (T-29) valid 00 at 0x2000 line 2 then 0x1000 line 4 -> line_number 4 address 0x1000 prev_address 0x2000 code 'HEX_NON_MONOTONIC'; (T-30) zero-length 00 at 0x0000 -> empty list
module: s19_app/hexfile.py

IntelHexFile.validate_all
req: R-VH-008
in: bool strict=False
out: bool ok
func: returns overall Intel HEX file validity checking non-empty records, checksum validity, error-tier load errors, conflicting overlaps, and warning-tier findings under strict mode
examples: (T-31) clean or non-monotonic-only HEX -> True; (T-32) empty or missing EOF or conflict overlap -> False; (T-33) identical overwrite or 64K wrap only -> True when strict=False, False when strict=True
module: s19_app/hexfile.py

build_parser
req: R-VH-009
in: None
out: argparse.ArgumentParser parser
func: builds CLI argument parser adding --strict flag on verify subcommand for S19 and Intel HEX files
examples: (T-34) parse_args(['verify', 'fw.hex', '--strict']) -> command 'verify' file 'fw.hex' strict True
module: s19_app/cli.py

dispatch
req: R-VH-009
in: argparse.Namespace args, argparse.ArgumentParser parser
out: int exit_code
func: dispatches CLI subcommands with verify reporting sanitized ASD-STE100 error, overlap, warning, and info summaries and returning exit code 0, 1, or 3
examples: (T-35) verify clean or non-monotonic S19/HEX -> exit_code 0; (T-36) verify syntax error or conflict overlap -> exit_code 1; (T-37) verify identical-byte overwrite default -> exit_code 0, with --strict -> exit_code 3
module: s19_app/cli.py
