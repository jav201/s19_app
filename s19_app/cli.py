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
    verify_parser = subparsers.add_parser("verify", help="Verify an S19 or Intel HEX firmware file")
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

    # audit (Audit v2: firmware + A2L + MAC integrity verification & Variant C+ reports)
    audit_parser = subparsers.add_parser(
        "audit",
        help="Run Audit v2 integrity checks across S19/HEX, A2L, and MAC with HTML/MD/JSON reports",
    )
    audit_parser.add_argument(
        "file",
        nargs="?",
        default=None,
        help="Optional positional firmware file (.s19, .s28, .s37, .srec, .mot, .hex, .ihex)",
    )
    audit_parser.add_argument(
        "--fw",
        dest="fw",
        default=None,
        help="Path to firmware file (.s19 / .hex)",
    )
    audit_parser.add_argument(
        "--a2l",
        dest="a2l",
        default=None,
        help="Path to ASAM MCD-2 MC .a2l file",
    )
    audit_parser.add_argument(
        "--mac",
        dest="mac",
        default=None,
        help="Path to .mac symbol table file",
    )
    audit_parser.add_argument(
        "--format",
        dest="report_format",
        choices=("html", "md", "json", "both"),
        default="html",
        help="Report format when --out is specified (default: html)",
    )
    audit_parser.add_argument(
        "--out",
        dest="out",
        default=None,
        help="Output file path (or stem/directory when --format both)",
    )
    audit_parser.add_argument(
        "--strict",
        action="store_true",
        default=False,
        help="Exit with code 3 when warnings exist with zero errors",
    )
    audit_parser.add_argument(
        "--json-summary",
        action="store_true",
        default=False,
        help="Print strict RFC 8259 Audit v2 JSON summary to stdout",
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

    # diff (A2B binary firmware diff + optional MD/HTML report)
    diff_parser = subparsers.add_parser(
        "diff",
        help="Compare two firmware images (S19/HEX) and optionally write MD/HTML diff reports",
    )
    diff_parser.add_argument("file_a", help="Path to baseline firmware image (A)")
    diff_parser.add_argument("file_b", help="Path to candidate firmware image (B)")
    diff_parser.add_argument("--a2l", default=None, help="Optional ASAM .a2l file for symbol annotation")
    diff_parser.add_argument("--mac", default=None, help="Optional .mac file for symbol annotation")
    diff_parser.add_argument("--out", default=None, help="Optional report file path (or stem/dir when --format both)")
    diff_parser.add_argument(
        "--format",
        dest="report_format",
        choices=("md", "html", "both"),
        default="html",
        help="Diff report format when --out is given (default: html)",
    )
    diff_parser.add_argument(
        "--fail-on-diff",
        action="store_true",
        default=False,
        help="Exit with code 2 when any byte differences exist between A and B",
    )

    # cdfx-export (CDFX parse + A2L reconciliation + Patch JSON v2.0 export)
    cdfx_parser = subparsers.add_parser(
        "cdfx-export",
        help="Reconcile a .cdfx calibration file against A2L/firmware and export v2.0 Patch JSON",
    )
    cdfx_parser.add_argument("cdfx", help="Path to ASAM CDF 2.0/2.1 .cdfx file")
    cdfx_parser.add_argument("--a2l", required=True, help="Path to ASAM MCD-2 MC .a2l file")
    cdfx_parser.add_argument("--image", required=True, help="Path to baseline firmware image (.s19 / .hex)")
    cdfx_parser.add_argument("--out", required=True, help="Output Patch JSON file path")
    cdfx_parser.add_argument(
        "--addressing",
        choices=("symbol", "address"),
        default="symbol",
        help="Change entry addressing mode in exported Patch JSON (default: symbol)",
    )
    cdfx_parser.add_argument(
        "--all-items",
        action="store_true",
        default=False,
        help="Include unchanged items instead of exporting changed entries only",
    )
    cdfx_parser.add_argument(
        "--strict-limits",
        action="store_true",
        default=False,
        help="Reject export if any selected item carries A2L limit warnings",
    )

    # flow-run (headless saved Flow execution + optional MD/HTML flow report)
    flow_parser = subparsers.add_parser(
        "flow-run",
        help="Execute a saved flows/<name>.json workflow headlessly inside a project directory",
    )
    flow_parser.add_argument("flow", help="Path to saved flow JSON file")
    flow_parser.add_argument(
        "--project-dir",
        required=True,
        help="Project workarea directory resolving flow block references and outputs",
    )
    flow_parser.add_argument("--a2l", default=None, help="Optional project .a2l file")
    flow_parser.add_argument("--mac", default=None, help="Optional project .mac file")
    flow_parser.add_argument("--report", default=None, help="Optional output report path (or stem/dir)")
    flow_parser.add_argument(
        "--format",
        dest="report_format",
        choices=("md", "html", "both"),
        default="html",
        help="Flow report format when --report is given (default: html)",
    )
    flow_parser.add_argument(
        "--strict",
        action="store_true",
        default=False,
        help="Exit with code 3 if the flow completes with advisory issues",
    )

    # compare-cal (Full Calibration Set Compare: S19/HEX + A2L [+ MAC])
    cal_parser = subparsers.add_parser(
        "compare-cal",
        help="Compare two full calibration sets (firmware + A2L [+ MAC]) and optionally export deltas",
    )
    cal_parser.add_argument("--a-image", required=True, help="Set A firmware image (.s19 / .hex)")
    cal_parser.add_argument("--a-a2l", required=True, help="Set A ASAM .a2l file")
    cal_parser.add_argument("--a-mac", default=None, help="Optional Set A .mac file")
    cal_parser.add_argument("--a-label", default="", help="Optional Set A label")
    cal_parser.add_argument("--b-image", required=True, help="Set B firmware image (.s19 / .hex)")
    cal_parser.add_argument("--b-a2l", required=True, help="Set B ASAM .a2l file")
    cal_parser.add_argument("--b-mac", default=None, help="Optional Set B .mac file")
    cal_parser.add_argument("--b-label", default="", help="Optional Set B label")
    cal_parser.add_argument("--out", default=None, help="Optional report output path (or stem/dir)")
    cal_parser.add_argument(
        "--format",
        dest="report_format",
        choices=("md", "html", "both"),
        default="html",
        help="Calibration report format when --out is given (default: html)",
    )
    cal_parser.add_argument(
        "--export-patch",
        default=None,
        help="Optional v2.0 Patch JSON output path for changed calibration symbols",
    )
    cal_parser.add_argument(
        "--direction",
        choices=("a_to_b", "b_to_a"),
        default="a_to_b",
        help="Patch export direction (default: a_to_b)",
    )
    cal_parser.add_argument(
        "--addressing",
        choices=("symbol", "address"),
        default="symbol",
        help="Exported Patch JSON addressing mode (default: symbol)",
    )
    cal_parser.add_argument(
        "--fail-on-diff",
        action="store_true",
        default=False,
        help="Exit with code 2 when any calibration symbol or binary byte differs",
    )
    return parser


def _write_s19(path: str, s19: S19File) -> None:
    out_path = Path(path)
    with out_path.open('w', encoding='utf-8') as handle:
        for record in s19.records:
            handle.write(str(record) + '\n')
    logger.info("Saved S19 to %s", out_path)


def _load_s19(path: str) -> S19File:
    return S19File(path)


def _load_firmware_mem_map(file_path: str) -> dict[int, int]:
    """
    Summary:
        Load an S19 or Intel HEX firmware file into a sparse address-to-byte map.

    Args:
        file_path (str): Path to the candidate S19 or Intel HEX firmware image.

    Returns:
        dict[int, int]: Mapping of mapped byte addresses to integer byte values.

    Raises:
        OSError: If the file is missing, non-regular, or unreadable.
        ValueError: If firmware record parsing fails.

    Data Flow:
        - Delegate regular-file validation and format sniffing to ``_load_firmware_for_verify``.
        - Return ``dict(firmware.memory)`` for Intel HEX or ``build_mem_map_s19(firmware)`` for S19.

    Dependencies:
        Uses:
            - ``_load_firmware_for_verify``
            - ``build_mem_map_s19``
        Used by:
            - ``s19_app.cli_workflows._load_firmware_mem_map``

    Example:
        >>> callable(_load_firmware_mem_map)
        True
    """
    from .render.hexview import build_mem_map_s19

    firmware = _load_firmware_for_verify(file_path)
    if isinstance(firmware, IntelHexFile):
        return dict(firmware.memory)
    return build_mem_map_s19(firmware)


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


def _run_audit_command(args: argparse.Namespace) -> int:
    """Execute headless Audit v2 verification across S19/HEX, A2L, and MAC artifacts."""
    from .render.hexview import build_mem_map_s19
    from .tui.a2l import enrich_a2l_tags_with_values, parse_a2l_file
    from .tui.mac import parse_mac_file
    from .tui.services.artifact_diff_report_service import _write_report_atomic
    from .tui.services.integrity_audit_report_service import (
        render_integrity_audit_html,
        render_integrity_audit_json,
        render_integrity_audit_md,
    )
    from .validation import (
        CoverageMetrics,
        ValidationReport,
        build_audit_summary_v2,
        run_a2l_semantic_checks,
        validate_a2l_structure,
        validate_artifact_consistency,
        validate_mac_records,
    )

    fw_arg = getattr(args, "fw", None) or getattr(args, "file", None)
    a2l_arg = getattr(args, "a2l", None)
    mac_arg = getattr(args, "mac", None)
    if not (fw_arg or a2l_arg or mac_arg):
        console.print(
            Text(
                "ERROR: audit requires at least one input (--fw / positional firmware, --a2l, or --mac).",
                style="bold red",
            )
        )
        return 1

    fw_ranges: list[tuple[int, int]] = []
    fw_mem_map: dict[int, int] | None = None
    fw_overlaps: set[int] = set()
    fw_findings: list[dict] = []
    fw_artifact = "s19"
    fw_name = ""

    if fw_arg:
        try:
            firmware = _load_firmware_for_verify(str(fw_arg))
        except OSError as exc:
            safe_p = sanitize_diagnostic_text(str(fw_arg))
            safe_e = sanitize_diagnostic_text(str(exc))
            console.print(Text(f"ERROR: Could not read firmware '{safe_p}': {safe_e}", style="red"))
            return 1
        fw_name = Path(str(fw_arg)).name
        fw_findings = firmware.get_validation_findings()
        if isinstance(firmware, IntelHexFile):
            fw_artifact = "hex"
            fw_ranges = list(firmware.get_ranges())
            fw_mem_map = dict(firmware.memory)
            ov_fn = getattr(firmware, "get_overlap_addresses", None)
            fw_overlaps = set(ov_fn()) if callable(ov_fn) else set()
        else:
            fw_artifact = "s19"
            fw_ranges = list(firmware.get_memory_ranges())
            fw_mem_map = build_mem_map_s19(firmware)
            fw_overlaps = set(firmware.get_overlap_addresses())

    a2l_data: dict | None = None
    a2l_tags: list[dict] = []
    a2l_name = ""
    if a2l_arg:
        a2l_path = Path(str(a2l_arg))
        if not a2l_path.is_file():
            console.print(
                Text(
                    f"ERROR: Could not read A2L file '{sanitize_diagnostic_text(str(a2l_arg))}'.",
                    style="red",
                )
            )
            return 1
        try:
            a2l_data = parse_a2l_file(a2l_path)
            a2l_tags = (
                enrich_a2l_tags_with_values(a2l_data, fw_mem_map)
                if fw_mem_map is not None
                else list(a2l_data.get("tags") or [])
            )
            a2l_name = a2l_path.name
        except OSError as exc:
            console.print(
                Text(
                    f"ERROR: Failed parsing A2L '{sanitize_diagnostic_text(str(a2l_arg))}': "
                    f"{sanitize_diagnostic_text(str(exc))}",
                    style="red",
                )
            )
            return 1

    mac_records: list[dict] = []
    mac_name = ""
    if mac_arg:
        mac_path = Path(str(mac_arg))
        if not mac_path.is_file():
            console.print(
                Text(
                    f"ERROR: Could not read MAC file '{sanitize_diagnostic_text(str(mac_arg))}'.",
                    style="red",
                )
            )
            return 1
        try:
            mac_records = list(parse_mac_file(mac_path).get("records") or [])
            mac_name = mac_path.name
        except OSError as exc:
            console.print(
                Text(
                    f"ERROR: Failed parsing MAC '{sanitize_diagnostic_text(str(mac_arg))}': "
                    f"{sanitize_diagnostic_text(str(exc))}",
                    style="red",
                )
            )
            return 1

    if fw_arg:
        report = validate_artifact_consistency(
            mac_records=mac_records,
            a2l_tags=a2l_tags,
            a2l_data=a2l_data,
            s19_ranges=fw_ranges,
            overlapped_addresses=fw_overlaps,
            firmware_findings=fw_findings,
            firmware_artifact=fw_artifact,
            firmware_mem_map=fw_mem_map,
            firmware_filename=fw_name,
        )
        # When --mac was not supplied, drop bogus "missing from MAC" cross noise
        if not mac_arg:
            filtered = [i for i in report.issues if i.code != "CROSS_A2L_ONLY_SYMBOL"]
            if len(filtered) != len(report.issues):
                prev_sum = report.audit_summary
                prev_stats: dict = {}
                if prev_sum is not None:
                    raw_c = {
                        k: v for k, v in prev_sum.raw_counts_by_code.items() if k != "CROSS_A2L_ONLY_SYMBOL"
                    }
                    prev_stats = {
                        "raw_counts_by_code": raw_c,
                        "pair_cap_hit": prev_sum.pair_cap_hit,
                    }
                report = ValidationReport(
                    issues=filtered,
                    coverage=report.coverage,
                    audit_summary=build_audit_summary_v2(
                        filtered,
                        a2l_data=a2l_data,
                        a2l_tags=a2l_tags,
                        audit_stats=prev_stats,
                        firmware_mem_map=fw_mem_map,
                        firmware_provenance=(
                            prev_sum.firmware_provenance if prev_sum is not None else {}
                        ),
                    ),
                )
    else:
        # Standalone A2L and/or MAC audit without a firmware image: avoid false
        # "not present in S19 image" warnings while running all structural,
        # overlap, semantic, and MAC checks.
        audit_stats: dict = {}
        standalone_issues = []
        if mac_records:
            standalone_issues.extend(
                validate_mac_records(mac_records, a2l_tags=a2l_tags)
            )
        if a2l_data is not None:
            standalone_issues.extend(
                validate_a2l_structure(
                    a2l_data, tags=a2l_tags, audit_stats_out=audit_stats
                )
            )
            standalone_issues.extend(
                run_a2l_semantic_checks(
                    a2l_data, a2l_tags, stats_out=audit_stats
                )
            )
        report = ValidationReport(
            issues=standalone_issues,
            coverage=CoverageMetrics(
                mac_total=sum(1 for r in mac_records if r.get("parse_ok")),
                a2l_total=len(a2l_tags),
            ),
            audit_summary=build_audit_summary_v2(
                standalone_issues,
                a2l_data=a2l_data,
                a2l_tags=a2l_tags,
                audit_stats=audit_stats,
            ),
        )
    summary = report.audit_summary
    assert summary is not None

    out_arg = getattr(args, "out", None)
    fmt = str(getattr(args, "report_format", "html") or "html").lower()
    written_paths: list[Path] = []
    if out_arg:
        out_path = Path(str(out_arg))
        try:
            if fmt == "both":
                if out_path.is_dir():
                    md_target = out_path / "integrity-audit-report.md"
                    html_target = out_path / "integrity-audit-report.html"
                else:
                    md_target = out_path.with_suffix(".md")
                    html_target = out_path.with_suffix(".html")
                md_target.parent.mkdir(parents=True, exist_ok=True)
                _write_report_atomic(
                    md_target,
                    render_integrity_audit_md(
                        report,
                        a2l_data=a2l_data,
                        a2l_records=a2l_tags,
                        firmware_name=fw_name,
                        a2l_name=a2l_name,
                        mac_name=mac_name,
                    ).replace("\r\n", "\n"),
                )
                _write_report_atomic(
                    html_target,
                    render_integrity_audit_html(
                        report,
                        a2l_data=a2l_data,
                        a2l_records=a2l_tags,
                        firmware_name=fw_name,
                        a2l_name=a2l_name,
                        mac_name=mac_name,
                    ).replace("\r\n", "\n"),
                )
                written_paths.extend([md_target, html_target])
            else:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                if fmt == "md":
                    content = render_integrity_audit_md(
                        report,
                        a2l_data=a2l_data,
                        a2l_records=a2l_tags,
                        firmware_name=fw_name,
                        a2l_name=a2l_name,
                        mac_name=mac_name,
                    )
                elif fmt == "json":
                    content = render_integrity_audit_json(
                        report,
                        a2l_data=a2l_data,
                        a2l_records=a2l_tags,
                        firmware_name=fw_name,
                        a2l_name=a2l_name,
                        mac_name=mac_name,
                    )
                else:
                    content = render_integrity_audit_html(
                        report,
                        a2l_data=a2l_data,
                        a2l_records=a2l_tags,
                        firmware_name=fw_name,
                        a2l_name=a2l_name,
                        mac_name=mac_name,
                    )
                _write_report_atomic(out_path, content.replace("\r\n", "\n"))
                written_paths.append(out_path)
        except OSError as exc:
            console.print(
                Text(
                    f"ERROR: Could not write report to '{sanitize_diagnostic_text(str(out_arg))}': "
                    f"{sanitize_diagnostic_text(str(exc))}",
                    style="red",
                )
            )
            return 1

    if getattr(args, "json_summary", False):
        print(
            render_integrity_audit_json(
                report,
                a2l_data=a2l_data,
                a2l_records=a2l_tags,
                firmware_name=fw_name,
                a2l_name=a2l_name,
                mac_name=mac_name,
            ),
            end="",
        )
    else:
        verdict_style = (
            "bold red"
            if summary.overall_verdict == "BLOCK"
            else ("bold yellow" if summary.overall_verdict == "WARN" else "bold green")
        )
        console.print(Text(f"Audit v2 Verdict: {summary.overall_verdict}", style=verdict_style))
        for g in summary.gates:
            g_style = "red" if g.status == "BLOCK" else ("yellow" if g.status == "WARN" else "green")
            console.print(
                Text(
                    f"  [{g.status:5s}] {g.domain:<16s} "
                    f"E={g.errors} W={g.warnings} I={g.infos} "
                    f"clusters={g.clusters}" + (f" trunc={g.truncated}" if g.truncated else ""),
                    style=g_style,
                )
            )
        raw_e = summary.raw_counts_by_severity.get("ERROR", 0)
        raw_w = summary.raw_counts_by_severity.get("WARNING", 0)
        raw_i = summary.raw_counts_by_severity.get("INFO", 0)
        console.print(
            Text(
                f"Summary: {raw_e} ERROR, {raw_w} WARNING, {raw_i} INFO "
                f"({len(summary.island_clusters)} actionable cluster(s))",
                style=verdict_style,
            )
        )
        for wp in written_paths:
            console.print(Text(f"Report written: {wp}", style="cyan"))

    strict = bool(getattr(args, "strict", False))
    if summary.overall_verdict == "BLOCK":
        return 1
    if strict and summary.overall_verdict == "WARN":
        return STRICT_VERIFY_EXIT_CODE
    return 0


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
    if args.command == "audit":
        return _run_audit_command(args)
    if args.command == "diff":
        from .cli_workflows import run_diff_command

        return run_diff_command(args, console=console)
    if args.command == "cdfx-export":
        from .cli_workflows import run_cdfx_export_command

        return run_cdfx_export_command(args, console=console)
    if args.command == "flow-run":
        from .cli_workflows import run_flow_command

        return run_flow_command(args, console=console)
    if args.command == "compare-cal":
        from .cli_workflows import run_compare_cal_command

        return run_compare_cal_command(args, console=console)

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
