import argparse
import logging
import os
from pathlib import Path
import stat
from typing import Union

from rich.console import Console
from rich.text import Text

from .core import S19File, sanitize_diagnostic_text
from .hexfile import IntelHexFile
from .version import __version__


console = Console()
logger = logging.getLogger(__name__)

#: Exit code returned by ``verify --strict`` when warnings exist with zero errors.
STRICT_VERIFY_EXIT_CODE: int = 3

#: Maximum findings printed per severity category in ``verify`` output.
MAX_VERIFY_DISPLAY_ITEMS: int = 10

#: Maximum bytes inspected when sniffing an unknown extension for ``verify``.
_VERIFY_SNIFF_BYTES: int = 4096

#: Explicit S-record extensions routed directly to ``S19File``.
_S19_SUFFIXES: frozenset[str] = frozenset({".s19", ".s28", ".s37", ".srec", ".mot"})

#: Explicit Intel HEX extensions routed directly to ``IntelHexFile``.
_HEX_SUFFIXES: frozenset[str] = frozenset({".hex", ".ihex"})


def _configure_logging() -> None:
    logging.basicConfig(level=logging.INFO, format='[%(levelname)s] %(message)s')


def _add_file_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="Path to .s19 file")


def build_parser() -> argparse.ArgumentParser:
    """
    Summary:
        Construct the CLI argument parser for S19 and Intel HEX operations.

    Args:
        None

    Returns:
        argparse.ArgumentParser: Configured top-level parser with subcommands
            including ``verify`` (with ``--strict`` flag for S19 and Intel HEX).

    Data Flow:
        - Register existing S19 inspection and patching subcommands unchanged.
        - Configure ``verify`` to accept S19/Intel HEX firmware paths and
          optional ``--strict`` warning-gating flag.

    Dependencies:
        Uses:
            - ``_add_file_argument``
        Used by:
            - ``main``

    Example:
        >>> args = build_parser().parse_args(["verify", "fw.hex", "--strict"])
        >>> (args.command, args.file, args.strict)
        ('verify', 'fw.hex', True)
    """
    parser = argparse.ArgumentParser(description="S19 Patcher and Viewer Tool")
    subparsers = parser.add_subparsers(dest="command")

    # info
    info_parser = subparsers.add_parser("info", help="Show general file info")
    _add_file_argument(info_parser)

    # layout
    layout_parser = subparsers.add_parser("layout", help="Show memory layout (ranges + gaps)")
    _add_file_argument(layout_parser)

    # ranges
    ranges_parser = subparsers.add_parser("ranges", help="Show memory ranges")
    _add_file_argument(ranges_parser)

    # gaps
    gaps_parser = subparsers.add_parser("gaps", help="Show memory gaps")
    _add_file_argument(gaps_parser)

    # version
    subparsers.add_parser("version", help="Show tool version")

    # verify
    verify_parser = subparsers.add_parser(
        "verify", help="Verify an S19 or Intel HEX firmware file"
    )
    verify_parser.add_argument(
        "file",
        help="Path to firmware file (.s19, .s28, .s37, .srec, .mot, .hex, .ihex)",
    )
    verify_parser.add_argument(
        "--strict",
        action="store_true",
        default=False,
        help="Exit with code 3 when warnings are present with zero errors",
    )

    #update-checksums (Not expected to be used but rather haveit as a safety net)
    update_checksums_parser = subparsers.add_parser("update-checksums", help="Force re-calculation of checksums for all records")
    _add_file_argument(update_checksums_parser)

    # dump
    dump_parser = subparsers.add_parser("dump", help="Visualize memory window")
    _add_file_argument(dump_parser)
    dump_parser.add_argument("--start", type=lambda x: int(x, 0), required=True)
    dump_parser.add_argument("--length", type=int, default=64)

    # dump-by-range
    dump_range_parser = subparsers.add_parser("dump-by-range", help="Visualize memory grouped by used ranges")
    _add_file_argument(dump_range_parser)
    dump_range_parser.add_argument("--output", type=str, help="Optional path to save the memory dump")

    # dump-all
    dump_all_parser = subparsers.add_parser("dump-all", help="Visualize entire memory")
    _add_file_argument(dump_all_parser)

    # patch-str
    patch_parser = subparsers.add_parser("patch-str", help="Patch a string into memory")
    _add_file_argument(patch_parser)
    patch_parser.add_argument("--addr", type=lambda x: int(x, 0), required=True)
    patch_parser.add_argument("--text", type=str, required=True)
    patch_parser.add_argument("--encoding", type=str, default='ascii')
    patch_parser.add_argument("--save-as", type=str, help="Optional output path to save the patched file immediately")

    #patch-hex
    patch_hex_parser = subparsers.add_parser("patch-hex", help="Patch raw hex bytes into memory")
    _add_file_argument(patch_hex_parser)
    patch_hex_parser.add_argument("--addr", type=lambda x: int(x, 0), required=True, help="Start memory address")
    patch_hex_parser.add_argument("--bytes", required=True, help="Hex byte values, space-separated (e.g., '01 02 FF')")
    patch_hex_parser.add_argument("--save-as", type=str, help="Optional output file for saving patched result")

    # save
    save_parser = subparsers.add_parser("save", help="Export patched S19 file")
    _add_file_argument(save_parser)
    save_parser.add_argument("--output", type=str, required=True)
    return parser


def _write_s19(path: str, s19: S19File) -> None:
    out_path = Path(path)
    with out_path.open('w', encoding='utf-8') as handle:
        for record in s19.records:
            handle.write(str(record) + '\n')
    logger.info("Saved S19 to %s", out_path)


def _load_s19(path: str) -> S19File:
    return S19File(path)


def _load_firmware_for_verify(file_path: str) -> Union[S19File, IntelHexFile]:
    """
    Summary:
        Load a firmware image as ``S19File`` or ``IntelHexFile`` for CLI verify,
        routing explicit extensions directly and sniffing unknown extensions safely.

    Args:
        file_path (str): Path to the candidate S19 or Intel HEX file.

    Returns:
        Union[S19File, IntelHexFile]: Loaded firmware object exposing
            ``get_validation_findings()``.

    Raises:
        OSError: If the file cannot be opened, is not a regular file (including
            POSIX FIFOs, directories, or devices regardless of extension), or
            fails to read.

    Data Flow:
        - Open non-blocking and verify a regular file via ``stat.S_ISREG``
          unconditionally before suffix dispatch so FIFOs and directories never
          hang or dump tracebacks regardless of extension.
        - Check explicit ``_HEX_SUFFIXES`` and ``_S19_SUFFIXES`` next so corrupt
          ``.s19`` files starting with ``:`` are never misrouted to Intel HEX.
        - For unknown or missing extensions, read at most 4096 bytes from the
          opened descriptor, strip a leading UTF-8 BOM, and inspect the first
          ASCII-trimmed non-empty line.
        - Route to ``IntelHexFile`` if that line starts with ``b":"``, else
          route to ``_load_s19``.

    Dependencies:
        Uses:
            - ``_HEX_SUFFIXES``
            - ``_S19_SUFFIXES``
            - ``_VERIFY_SNIFF_BYTES``
            - ``IntelHexFile``
            - ``_load_s19``
        Used by:
            - ``dispatch``
    """
    suffix = Path(file_path).suffix.lower()
    needs_sniff = suffix not in _HEX_SUFFIXES and suffix not in _S19_SUFFIXES

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(file_path, flags)
    prefix = b""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Not a regular file: {file_path}")
        if needs_sniff:
            prefix = os.read(fd, _VERIFY_SNIFF_BYTES)
    finally:
        os.close(fd)

    if suffix in _HEX_SUFFIXES:
        return IntelHexFile(file_path)
    if suffix in _S19_SUFFIXES:
        return _load_s19(file_path)

    if prefix.startswith(b"\xef\xbb\xbf"):
        prefix = prefix[3:]
    for raw_line in prefix.splitlines():
        stripped = raw_line.strip(b" \t\r\n")
        if not stripped:
            continue
        if stripped.startswith(b":"):
            return IntelHexFile(file_path)
        break
    return _load_s19(file_path)


def _format_verify_finding_line(finding: dict) -> str:
    """Format one validation finding into a sanitized ASD-STE100 single-line row."""
    code = sanitize_diagnostic_text(str(finding.get("code", "UNKNOWN")))
    message = sanitize_diagnostic_text(str(finding.get("message", "")))
    line_number = finding.get("line_number")
    address = finding.get("address")
    parts = [f"[{code}]"]
    if line_number is not None:
        parts.append(f"line {line_number}")
    if address is not None:
        parts.append(f"0x{address:08X}")
    prefix = " ".join(parts)
    return f"  - {prefix}: {message}" if message else f"  - {prefix}"


def _print_verify_section(
    label: str,
    plural_label: str,
    items: list[dict],
    *,
    header_style: str,
    item_style: str,
) -> None:
    """Render one capped verify severity section safely via ``rich.text.Text``."""
    if not items:
        return
    console.print(Text(f"{label} ({len(items)}):", style=header_style))
    for item in items[:MAX_VERIFY_DISPLAY_ITEMS]:
        console.print(Text(_format_verify_finding_line(item), style=item_style))
    omitted = len(items) - MAX_VERIFY_DISPLAY_ITEMS
    if omitted > 0:
        console.print(
            Text(
                f"  ... {omitted} more {plural_label} omitted",
                style="yellow",
            )
        )


def _run_verify_command(args: argparse.Namespace) -> int:
    """
    Summary:
        Execute the CLI ``verify`` subcommand with unified 4-tier findings,
        capped markup-safe output, and strict warning exit-code gating.

    Args:
        args (argparse.Namespace): Parsed arguments with ``file`` and optional
            ``strict`` attributes.

    Returns:
        int: ``1`` on any error or file read failure, ``3``
            (``STRICT_VERIFY_EXIT_CODE``) under ``--strict`` when warnings exist
            with zero errors, or ``0`` otherwise.

    Data Flow:
        - Load the firmware image via ``_load_firmware_for_verify``, catching
          ``OSError`` cleanly and printing a sanitized error summary.
        - Retrieve unified findings from ``firmware.get_validation_findings()``
          and partition into ERROR, WARNING, and INFO lists without duplication.
        - Render each non-empty category capped at ``MAX_VERIFY_DISPLAY_ITEMS``
          using ``rich.text.Text`` and print exact uncapped summary totals.

    Dependencies:
        Uses:
            - ``_load_firmware_for_verify``
            - ``_print_verify_section``
            - ``sanitize_diagnostic_text``
            - ``STRICT_VERIFY_EXIT_CODE``
        Used by:
            - ``dispatch``
    """
    try:
        firmware = _load_firmware_for_verify(args.file)
    except OSError as exc:
        safe_path = sanitize_diagnostic_text(str(args.file))
        safe_err = sanitize_diagnostic_text(str(exc))
        console.print(
            Text(
                f"ERROR: Could not read file '{safe_path}': {safe_err}",
                style="red",
            )
        )
        console.print(Text("Summary: 1 ERROR, 0 WARNING, 0 INFO", style="bold red"))
        return 1

    findings = firmware.get_validation_findings()
    error_findings = [f for f in findings if f.get("severity") == "error"]
    warning_findings = [f for f in findings if f.get("severity") == "warning"]
    info_findings = [f for f in findings if f.get("severity") == "info"]

    _print_verify_section(
        "ERROR",
        "errors",
        error_findings,
        header_style="bold red",
        item_style="red",
    )
    _print_verify_section(
        "WARNING",
        "warnings",
        warning_findings,
        header_style="bold yellow",
        item_style="yellow",
    )
    _print_verify_section(
        "INFO",
        "info notices",
        info_findings,
        header_style="bold cyan",
        item_style="cyan",
    )

    if not error_findings and not warning_findings and not info_findings:
        console.print(
            Text(
                "Validation passed: no errors, warnings, or info notices found.",
                style="green",
            )
        )

    strict = bool(getattr(args, "strict", False))
    if error_findings:
        summary_style = "bold red"
        exit_code = 1
    elif strict and warning_findings:
        summary_style = "bold yellow"
        exit_code = STRICT_VERIFY_EXIT_CODE
    else:
        summary_style = "bold green" if not warning_findings else "bold yellow"
        exit_code = 0

    console.print(
        Text(
            f"Summary: {len(error_findings)} ERROR, "
            f"{len(warning_findings)} WARNING, "
            f"{len(info_findings)} INFO",
            style=summary_style,
        )
    )
    return exit_code


def dispatch(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """
    Summary:
        Dispatch parsed CLI arguments to the corresponding subcommand handler.

    Args:
        args (argparse.Namespace): Parsed CLI namespace containing ``command``
            and command-specific arguments.
        parser (argparse.ArgumentParser): Top-level parser used to print help
            when no command is selected.

    Returns:
        int: Process exit code (``0`` on success, ``1`` on error/read failure,
            ``3`` on ``verify --strict`` warning-only failure).

    Data Flow:
        - Handle ``version``, missing command, and ``verify`` before loading an
          S19 file eagerly so ``verify`` supports Intel HEX and handles ``OSError``.
        - Delegate ``verify`` to ``_run_verify_command``.
        - Preserve existing S19 inspection, dump, patch, checksum-update, and
          save subcommands unchanged.

    Dependencies:
        Uses:
            - ``_run_verify_command``
            - ``_load_s19``
            - ``_write_s19``
        Used by:
            - ``main``
    """
    if args.command == "version":
        console.print(f"[bold cyan]S19Tool version:[/bold cyan] {__version__}")
        return 0
    if not args.command:
        parser.print_help()
        return 0
    if args.command == "verify":
        return _run_verify_command(args)

    s19 = _load_s19(args.file)

    if args.command == "info":
        console.print(f"[bold cyan]File:[/bold cyan] {args.file}")
        console.print(f"[bold cyan]Endian:[/bold cyan] {s19.endian}")
        console.print(f"[bold cyan]Valid records:[/bold cyan] {sum(r.valid for r in s19.records)}")
        console.print("[bold cyan]Header:[/bold cyan] (see below)")
        s19.print_header()

    elif args.command == "layout":
        s19.show_memory_layout()

    elif args.command == "ranges":
        s19.show_memory_ranges()

    elif args.command == "gaps":
        s19.show_memory_gaps()

    elif args.command == "dump":
        s19.visualize_memory(start=args.start, length=args.length)

    elif args.command == "dump-all":
        s19.visualize_all()

    elif args.command == "patch-str":
        try:
            s19.set_string_at(address=args.addr, text=args.text, encoding=args.encoding)
            console.print(f"[green]Patched string '{args.text}' at 0x{args.addr:08X}[/green]")

            if args.save_as:
                _write_s19(args.save_as, s19)
                console.print(f"[cyan]Saved modified file to: {args.save_as}[/cyan]")

        except ValueError as e:
            console.print(f"[red]Error:[/red] {str(e)}")
            return 1

    elif args.command == "save":
        _write_s19(args.output, s19)
        console.print(f"[bold green]Saved modified file to:[/bold green] {args.output}")

    elif args.command == "update-checksums":
        for record in s19.records:
            record.checksum = record._calculate_checksum()
        console.print("[cyan]🔄 All checksums updated based on current data.[/cyan]")
    elif args.command == "dump-by-range":
        if args.output:
            with open(args.output, "w", encoding='utf-8') as f:
                s19.visualize_by_ranges(output_stream=f)
            console.print(f"[green]Memory dump saved to {args.output}[/green]")
        else:
            s19.visualize_by_ranges()
    
    elif args.command == "patch-hex":
        try:
            # Parse hex string into a list of integers
            hex_values = args.bytes.strip().split()
            byte_list = [int(h, 16) for h in hex_values]

            s19.set_bytes_at(args.addr, byte_list)
            console.print(f"[green]Patched {len(byte_list)} bytes at 0x{args.addr:08X}[/green]")

            if args.save_as:
                with open(args.save_as, "w", encoding="utf-8") as f:
                    for record in s19.records:
                        f.write(str(record) + "\n")
                console.print(f"[cyan]Saved modified file to: {args.save_as}[/cyan]")

        except ValueError as e:
            console.print(f"[red]Error:[/red] {str(e)}")
            return 1

    else:
        parser.print_help()
    return 0


def main(argv: list[str] | None = None) -> int:
    _configure_logging()
    parser = build_parser()
    args = parser.parse_args(argv)
    return dispatch(args, parser)


if __name__ == "__main__":
    raise SystemExit(main())
