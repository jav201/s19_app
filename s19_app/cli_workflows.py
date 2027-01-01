"""Headless CLI workflow runners bridging S19/HEX, CDFX, Flow, and Calibration services."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from rich.console import Console
from rich.text import Text

from .core import sanitize_diagnostic_text
from .hexfile import IntelHexFile
from .render.hexview import build_mem_map_s19
from .tui.a2l import parse_a2l_file
from .tui.mac import parse_mac_file
from .tui.services.artifact_diff_report_service import _write_report_atomic
from .tui.services.cdfx_import_service import (
    CdfxPatchExportConfig,
    plan_cdfx_patch_export,
    reconcile_cdfx_with_a2l,
)
from .tui.services.cdfx_reader import parse_cdfx_file
from .tui.services.compare_service import SOURCE_EXTERNAL, ImageSource, compare_images
from .tui.services.diff_report_service import (
    generate_diff_report,
    generate_diff_report_html,
)


def _print_error(console: Console, message: str) -> None:
    """
    Summary:
        Print a sanitized error line to ``console`` using ``rich.text.Text``.

    Args:
        console (Console): Target Rich console instance.
        message (str): Raw error description to sanitize and display.

    Returns:
        None.

    Raises:
        None.

    Data Flow:
        - Strip unsafe terminal control characters via ``sanitize_diagnostic_text``.
        - Emit a red ``Text`` renderable directly without markup interpretation.

    Dependencies:
        Uses:
            - ``sanitize_diagnostic_text``
        Used by:
            - ``run_diff_command``
            - ``run_cdfx_export_command``

    Example:
        >>> _print_error(Console(quiet=True), "missing input")
    """
    console.print(Text(f"ERROR: {sanitize_diagnostic_text(message)}", style="bold red"))


def _resolve_out_targets(
    out_arg: str,
    fmt: str,
    default_stem: str,
) -> List[Tuple[str, Path]]:
    """
    Summary:
        Resolve output file path targets from ``--out`` and ``--format``.

    Args:
        out_arg (str): Operator-supplied output file path, stem, or directory.
        fmt (str): Output format selector (``"md"``, ``"html"``, or ``"both"``).
        default_stem (str): Default file stem used when ``out_arg`` denotes a directory.

    Returns:
        List[Tuple[str, Path]]: Ordered ``(format_key, target_path)`` pairs.

    Raises:
        None.

    Data Flow:
        - Detect directory intent from trailing path separators or ``is_dir()``.
        - Emit both ``.md`` and ``.html`` targets for ``"both"``, or a single file path.

    Dependencies:
        Used by:
            - ``run_diff_command``

    Example:
        >>> [k for k, _ in _resolve_out_targets("out_dir/", "both", "a2b-diff")]
        ['md', 'html']
    """
    raw = str(out_arg)
    out_path = Path(raw)
    looks_like_dir = raw.endswith(("/", "\\")) or out_path.is_dir()
    fmt_norm = str(fmt or "html").lower()
    if fmt_norm == "both":
        if looks_like_dir:
            return [
                ("md", out_path / f"{default_stem}.md"),
                ("html", out_path / f"{default_stem}.html"),
            ]
        return [
            ("md", out_path.with_suffix(".md")),
            ("html", out_path.with_suffix(".html")),
        ]
    if looks_like_dir:
        return [(fmt_norm, out_path / f"{default_stem}.{fmt_norm}")]
    return [(fmt_norm, out_path)]


def _load_firmware_mem_map(path_str: str) -> Dict[int, int]:
    """
    Summary:
        Load an S19 or Intel HEX firmware file into an address-to-byte mapping.

    Args:
        path_str (str): Path to the firmware image file.

    Returns:
        Dict[int, int]: Sparse mapping of memory byte addresses to integer byte values.

    Raises:
        OSError: If the path does not reference a readable regular file.
        ValueError: If firmware record parsing fails critically.

    Data Flow:
        - Reuse ``s19_app.cli._load_firmware_for_verify`` for regular-file checks and sniffing.
        - Extract ``IntelHexFile.memory`` or build ``build_mem_map_s19`` for ``S19File``.

    Dependencies:
        Uses:
            - ``s19_app.cli._load_firmware_for_verify``
            - ``build_mem_map_s19``
        Used by:
            - ``run_diff_command``
            - ``run_cdfx_export_command``

    Example:
        >>> isinstance(_load_firmware_mem_map, object)
        True
    """
    from .cli import _load_firmware_for_verify

    firmware = _load_firmware_for_verify(path_str)
    if isinstance(firmware, IntelHexFile):
        return dict(firmware.memory)
    return build_mem_map_s19(firmware)


def _load_optional_a2l(path_str: Optional[str]) -> Optional[dict]:
    """
    Summary:
        Parse an optional ASAM A2L file when provided on the command line.

    Args:
        path_str (Optional[str]): Path to the ``.a2l`` file, or ``None``.

    Returns:
        Optional[dict]: Parsed A2L payload dictionary, or ``None`` when omitted.

    Raises:
        OSError: If ``path_str`` does not exist, is not a regular file, or fails to read.

    Data Flow:
        - Validate regular-file existence before delegating to ``parse_a2l_file``.

    Dependencies:
        Uses:
            - ``parse_a2l_file``
        Used by:
            - ``run_diff_command``
            - ``run_cdfx_export_command``

    Example:
        >>> _load_optional_a2l(None) is None
        True
    """
    if not path_str:
        return None
    a2l_path = Path(str(path_str))
    if not a2l_path.is_file():
        raise OSError(f"A2L file not found: {path_str}")
    return parse_a2l_file(a2l_path)


def _load_optional_mac(path_str: Optional[str]) -> Optional[List[Dict[str, Any]]]:
    """
    Summary:
        Parse an optional MAC symbol file when provided on the command line.

    Args:
        path_str (Optional[str]): Path to the ``.mac`` file, or ``None``.

    Returns:
        Optional[List[Dict[str, Any]]]: Parsed MAC record dictionaries, or ``None``.

    Raises:
        OSError: If ``path_str`` does not exist, is not a regular file, or fails to read.

    Data Flow:
        - Validate regular-file existence before calling ``parse_mac_file``.

    Dependencies:
        Uses:
            - ``parse_mac_file``
        Used by:
            - ``run_diff_command``

    Example:
        >>> _load_optional_mac(None) is None
        True
    """
    if not path_str:
        return None
    mac_path = Path(str(path_str))
    if not mac_path.is_file():
        raise OSError(f"MAC file not found: {path_str}")
    return list(parse_mac_file(mac_path).get("records") or [])


def run_diff_command(
    args: argparse.Namespace,
    *,
    console: Optional[Console] = None,
) -> int:
    """
    Summary:
        Compare two firmware images (S19/Intel HEX) headlessly and optionally write reports.

    Args:
        args (argparse.Namespace): Parsed arguments carrying ``file_a``, ``file_b``,
            optional ``a2l``, ``mac``, ``out``, ``report_format``, and ``fail_on_diff``.
        console (Optional[Console]): Optional Rich console for status output.

    Returns:
        int: ``0`` when complete (or identical with ``--fail-on-diff``), ``2`` when
        differences exist and ``--fail-on-diff`` is set, or ``1`` on input/write error.

    Raises:
        None: All expected I/O and validation errors are converted to exit code ``1``.

    Data Flow:
        - Load optional ``--a2l`` and ``--mac`` context artifacts.
        - Execute ``compare_images`` across the two ``SOURCE_EXTERNAL`` firmware inputs.
        - Print run/byte statistics and write requested MD/HTML reports atomically.

    Dependencies:
        Uses:
            - ``compare_images``
            - ``generate_diff_report``
            - ``generate_diff_report_html``
            - ``_write_report_atomic``
        Used by:
            - ``s19_app.cli.dispatch``

    Example:
        >>> callable(run_diff_command)
        True
    """
    out = console or Console()
    try:
        a2l_data = _load_optional_a2l(getattr(args, "a2l", None))
        mac_records = _load_optional_mac(getattr(args, "mac", None))
    except OSError as exc:
        _print_error(out, str(exc))
        return 1

    comparison = compare_images(
        ImageSource(kind=SOURCE_EXTERNAL, raw_path=str(args.file_a)),
        ImageSource(kind=SOURCE_EXTERNAL, raw_path=str(args.file_b)),
        base_dir=Path.cwd(),
        a2l_data=a2l_data,
        mac_records=mac_records,
    )
    if comparison.refused:
        for diag in comparison.diagnostics:
            _print_error(out, str(diag))
        if not comparison.diagnostics:
            _print_error(out, "Image comparison was refused.")
        return 1

    run_counts = comparison.stats.run_counts
    byte_counts = comparison.stats.byte_counts
    diff_runs = len(comparison.runs)
    if diff_runs == 0:
        out.print(Text("Images are byte-identical across all mapped addresses.", style="bold green"))
    else:
        summary_line = (
            f"Diff runs: {diff_runs} "
            f"(changed={run_counts.get('changed', 0)}, "
            f"only_a={run_counts.get('only_a', 0)}, "
            f"only_b={run_counts.get('only_b', 0)}); "
            f"bytes: changed={byte_counts.get('changed', 0)}, "
            f"only_a={byte_counts.get('only_a', 0)}, "
            f"only_b={byte_counts.get('only_b', 0)}"
        )
        out.print(Text(summary_line, style="bold yellow"))

    out_arg = getattr(args, "out", None)
    if out_arg:
        fmt = str(getattr(args, "report_format", "html") or "html").lower()
        targets = _resolve_out_targets(str(out_arg), fmt, "diff-report")
        try:
            mem_map_a = _load_firmware_mem_map(str(args.file_a))
            mem_map_b = _load_firmware_mem_map(str(args.file_b))
        except (OSError, ValueError) as exc:
            _print_error(out, f"Could not load memory map for report: {exc}")
            return 1

        def _utc_now() -> datetime:
            return datetime.now(timezone.utc)

        with tempfile.TemporaryDirectory(prefix="s19_cli_diff_") as tmp_dir:
            for fmt_key, target in targets:
                generator = (
                    generate_diff_report if fmt_key == "md" else generate_diff_report_html
                )
                rep = generator(
                    comparison,
                    mem_map_a=mem_map_a,
                    mem_map_b=mem_map_b,
                    project_dir=None,
                    dest_input=tmp_dir,
                    a2l_data=a2l_data,
                    mac_records=mac_records,
                    now_fn=_utc_now,
                )
                if not rep.written or rep.path is None:
                    msg = (
                        "; ".join(str(d) for d in rep.diagnostics)
                        or f"Failed generating {fmt_key.upper()} diff report."
                    )
                    _print_error(out, msg)
                    return 1
                try:
                    content = rep.path.read_text(encoding="utf-8").replace("\r\n", "\n")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    _write_report_atomic(target, content)
                except OSError as exc:
                    _print_error(out, f"Could not write report '{target}': {exc}")
                    return 1
                out.print(Text(f"Report written: {target}", style="cyan"))

    if bool(getattr(args, "fail_on_diff", False)) and diff_runs > 0:
        return 2
    return 0


def run_cdfx_export_command(
    args: argparse.Namespace,
    *,
    console: Optional[Console] = None,
) -> int:
    """
    Summary:
        Parse a CDFX calibration file, reconcile against A2L/firmware, and export v2.0 Patch JSON.

    Args:
        args (argparse.Namespace): Parsed arguments carrying ``cdfx``, ``a2l``,
            ``image``, ``out``, ``addressing``, ``all_items``, and ``strict_limits``.
        console (Optional[Console]): Optional Rich console for status output.

    Returns:
        int: ``0`` on verified export write, or ``1`` on parse, reconciliation,
        A2L rule, or write refusal.

    Raises:
        None: All expected errors are reported via console diagnostics with exit code ``1``.

    Data Flow:
        - Parse the ASAM CDF 2.0/2.1 file using ``parse_cdfx_file``.
        - Load A2L and firmware memory map, then reconcile via ``reconcile_cdfx_with_a2l``.
        - Build and round-trip-verify Patch JSON via ``plan_cdfx_patch_export``.
        - Persist output atomically through ``_write_report_atomic``.

    Dependencies:
        Uses:
            - ``parse_cdfx_file``
            - ``reconcile_cdfx_with_a2l``
            - ``plan_cdfx_patch_export``
            - ``_write_report_atomic``
        Used by:
            - ``s19_app.cli.dispatch``

    Example:
        >>> callable(run_cdfx_export_command)
        True
    """
    out = console or Console()
    doc = parse_cdfx_file(str(args.cdfx))
    if doc.refused:
        for diag in doc.diagnostics:
            _print_error(out, str(diag))
        if not doc.diagnostics:
            _print_error(out, "CDFX parse refused.")
        return 1

    try:
        a2l_data = _load_optional_a2l(str(args.a2l))
        mem_map = _load_firmware_mem_map(str(args.image))
    except (OSError, ValueError) as exc:
        _print_error(out, str(exc))
        return 1

    plan = reconcile_cdfx_with_a2l(doc, a2l_data, mem_map)
    if plan.refused:
        for diag in plan.diagnostics:
            _print_error(out, str(diag))
        if not plan.diagnostics:
            _print_error(out, "CDFX reconciliation refused.")
        return 1

    cfg = CdfxPatchExportConfig(
        addressing=str(getattr(args, "addressing", "symbol") or "symbol"),
        changed_only=not bool(getattr(args, "all_items", False)),
        strict_a2l=bool(getattr(args, "strict_limits", False)),
    )
    exp = plan_cdfx_patch_export(plan, a2l_data, cfg)
    if not exp.ok:
        for diag in exp.diagnostics:
            _print_error(out, str(diag))
        if not exp.diagnostics:
            _print_error(out, "CDFX patch JSON export refused.")
        return 1

    out_path = Path(str(args.out))
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        _write_report_atomic(out_path, exp.json_text.replace("\r\n", "\n"))
    except OSError as exc:
        _print_error(out, f"Could not write patch JSON '{out_path}': {exc}")
        return 1

    out.print(
        Text(
            f"Exported {exp.exported_count} entry(s) to {out_path} "
            f"(unchanged skipped={exp.skipped_unchanged_count}, "
            f"held_warnings={exp.held_warning_count}, "
            f"blocked={exp.blocked_count})",
            style="bold green",
        )
    )
    return 0
