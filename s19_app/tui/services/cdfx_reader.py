"""Security-hardened ASAM CDF 2.0 / 2.1 (``.cdfx``) XML reader.

Pure headless stdlib service (zero third-party XML dependencies, zero
``textual`` / ``rich`` / ``insight_style`` / ``logging`` imports) that reads
calibration datasets in ASAM CDF 2.0 / 2.1 XML format with strict
defense-in-depth protections:

- Rejects symbolic links (``os.lstat`` + ``O_NOFOLLOW``), non-regular files
  (``S_ISREG`` before and after open), embedded NUL bytes, and oversized inputs
  via a TOCTOU-safe bounded chunk read up to ``max_bytes + 1``.
- Parses XML in a single pass with ``xml.parsers.expat.ParserCreate`` driving
  ``xml.etree.ElementTree.TreeBuilder`` directly, wiring all five DTD/entity
  rejection handlers (``StartDoctypeDeclHandler``, ``EntityDeclHandler``,
  ``UnparsedEntityDeclHandler``, ``NotationDeclHandler``,
  ``ExternalEntityRefHandler``), enforcing an element nesting ceiling
  (``0 < max_depth <= 256``), capturing accurate 1-based XML line numbers via
  ``CurrentLineNumber``, and requiring an ``<MSRSW>`` root element.
- Normalizes ``<SW-INSTANCE-TREE-ORIGIN>`` symbolic/data paths purely as
  strings using ``PureWindowsPath`` (zero filesystem calls), stripping control
  characters, normalizing backslashes, handling UNC/drive/trailing-slash paths,
  and neutralizing ``..`` traversal segments.
- Extracts ``VALUE``, ``BOOLEAN``, ``ASCII``, ``VAL_BLK``, ``CURVE``, ``MAP``,
  and ``COM_AXIS`` instances (including ``<V>``, ``<VF>``, ``<VT>``, ``<VG>``)
  while collecting per-instance diagnostics for unsupported categories
  (``STRUCTURE``, ``BLOB``, unknown) or missing value content without aborting
  valid sibling instances.
"""

from __future__ import annotations

import os
import stat
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Dict, List, Optional, Tuple, Union
from xml.parsers import expat

#: Default maximum `.cdfx` input size in bytes (32 MiB).
DEFAULT_CDFX_MAX_BYTES: int = 32 * 1024 * 1024

#: Default maximum XML element nesting depth.
DEFAULT_CDFX_MAX_DEPTH: int = 64

#: Hard upper ceiling on caller-supplied ``max_depth`` (R-CDFX.2).
_MAX_ALLOWED_DEPTH: int = 256

#: Read chunk size for TOCTOU-safe bounded file reads (64 KiB).
_READ_CHUNK_BYTES: int = 64 * 1024

#: Supported Phase-1 ASAM CDF 2.0 / 2.1 instance categories (R-CDFX.3).
CDFX_SUPPORTED_CATEGORIES: frozenset[str] = frozenset(
    {
        "VALUE",
        "BOOLEAN",
        "ASCII",
        "VAL_BLK",
        "CURVE",
        "MAP",
        "COM_AXIS",
    }
)

#: Normalized category token emitted for unsupported/unknown CDFX categories.
CDFX_UNSUPPORTED_CATEGORY: str = "UNSUPPORTED"


class _CdfxSecurityError(Exception):
    """Internal exception raised when forbidden XML DTD/entity constructs appear."""


class _CdfxDepthError(Exception):
    """Internal exception raised when XML nesting depth exceeds ``max_depth``."""


@dataclass(frozen=True)
class CdfxOrigin:
    """
    Summary:
        Normalized provenance metadata from ``<SW-INSTANCE-TREE-ORIGIN>``.

    Args:
        symbolic_file_raw (str): Stripped raw ``<SYMBOLIC-FILE>`` text.
        symbolic_file_posix (str): Forward-slash normalized, traversal-neutralized
            symbolic file path.
        symbolic_file_name (str): Extracted symbolic file basename, or ``""`` on
            directory/trailing-slash/traversal-terminal paths.
        data_file_raw (str): Stripped raw ``<DATA-FILE>`` text.
        data_file_posix (str): Forward-slash normalized, traversal-neutralized
            data file path.
        data_file_name (str): Extracted data file basename, or ``""``.
        traversal_flagged (bool): ``True`` when either origin path contained one
            or more ``..`` parent-directory traversal segments.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Populated by :func:`_extract_origin` using :func:`normalize_origin_path`
          with zero filesystem calls.

    Dependencies:
        Used by:
            - CdfxDocument
            - cdfx_import_service.CdfxImportPlan
            - artifact_diff_report_service
    """

    symbolic_file_raw: str = ""
    symbolic_file_posix: str = ""
    symbolic_file_name: str = ""
    data_file_raw: str = ""
    data_file_posix: str = ""
    data_file_name: str = ""
    traversal_flagged: bool = False


@dataclass(frozen=True)
class CdfxAxisData:
    """
    Summary:
        Parsed axis container from one ``<SW-AXIS-CONT>`` element.

    Args:
        category (str): Uppercased axis category (e.g. ``STD_AXIS``,
            ``COM_AXIS``, ``FIX_AXIS``, ``CURVE_AXIS``, ``RES_AXIS``).
        unit (str): Axis display unit from ``<UNIT-DISPLAY-NAME>``.
        points (Tuple[str, ...]): Ordered axis breakpoint strings from
            ``<SW-VALUES-PHYS>``.
        instance_ref (str): Referenced shared axis symbol from
            ``<SW-INSTANCE-REF>`` when present.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Built by :func:`_extract_axes` for the X (index 0) and Y (index 1)
          axes of ``CURVE`` and ``MAP`` instances.

    Dependencies:
        Used by:
            - CdfxInstance
            - cdfx_import_service.CdfxImportItem
    """

    category: str = ""
    unit: str = ""
    points: Tuple[str, ...] = ()
    instance_ref: str = ""


@dataclass(frozen=True)
class CdfxHistoryEntry:
    """
    Summary:
        One calibration change-history entry from ``<SW-CS-HISTORY>/<CS-ENTRY>``.

    Args:
        date (str): Entry timestamp/date string from ``<DATE>``.
        author (str): Calibration engineer identifier from ``<CSUS>`` /
            ``<AUTHOR>``.
        state (str): Calibration workflow state from ``<STATE>``.
        remark (str): Calibration change remark text from ``<REMARK>``.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Built by :func:`_extract_history` in document order and carried into
          import plans and MD/HTML reports without truncation.

    Dependencies:
        Used by:
            - CdfxInstance
            - cdfx_import_service.CdfxImportItem
            - artifact_diff_report_service
    """

    date: str = ""
    author: str = ""
    state: str = ""
    remark: str = ""


@dataclass(frozen=True)
class CdfxInstance:
    """
    Summary:
        One parsed ``<SW-INSTANCE>`` calibration parameter record.

    Args:
        short_name (str): Calibration symbol identifier from ``<SHORT-NAME>``.
        long_name (str): Human-readable description from ``<LONG-NAME>``.
        category (str): Normalized CDFX category in
            :data:`CDFX_SUPPORTED_CATEGORIES` or :data:`CDFX_UNSUPPORTED_CATEGORY`.
        feature_ref (str): Feature group reference from ``<SW-FEATURE-REF>``.
        variant_id (str): Variant identifier from ``<SW-VARIANT>`` /
            ``<SW-VARIANT-REF>``.
        unit (str): Physical unit string from ``<UNIT-DISPLAY-NAME>``.
        values (Tuple[str, ...]): Flattened value strings in document order from
            ``<SW-VALUES-PHYS>`` (supporting ``<V>``, ``<VF>``, ``<VT>``,
            ``<VG>``).
        axis_x (Optional[CdfxAxisData]): First ``<SW-AXIS-CONT>`` (X axis) if
            present.
        axis_y (Optional[CdfxAxisData]): Second ``<SW-AXIS-CONT>`` (Y axis) if
            present.
        flags (Tuple[str, ...]): Calibration flags from ``<SW-CS-FLAGS>``.
        history (Tuple[CdfxHistoryEntry, ...]): Calibration history entries from
            ``<SW-CS-HISTORY>``.
        line_no (int): 1-based XML line number of the ``<SW-INSTANCE>`` start
            tag captured via expat ``CurrentLineNumber``.
        parse_diagnostic (str): Per-instance diagnostic for unsupported
            categories or missing value content; empty string when clean.
        value_rows (Tuple[Tuple[str, ...], ...]): Optional 2D ``<VG>`` row
            grouping preserved for matrix/map shape validation.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Produced by :func:`_extract_instance` during single-pass tree walk.
        - Consumed by :func:`cdfx_import_service.reconcile_cdfx_with_a2l`.

    Dependencies:
        Uses:
            - CdfxAxisData
            - CdfxHistoryEntry
        Used by:
            - CdfxDocument
            - cdfx_import_service
    """

    short_name: str
    long_name: str = ""
    category: str = ""
    feature_ref: str = ""
    variant_id: str = ""
    unit: str = ""
    values: Tuple[str, ...] = ()
    axis_x: Optional[CdfxAxisData] = None
    axis_y: Optional[CdfxAxisData] = None
    flags: Tuple[str, ...] = ()
    history: Tuple[CdfxHistoryEntry, ...] = ()
    line_no: int = 0
    parse_diagnostic: str = ""
    value_rows: Tuple[Tuple[str, ...], ...] = ()


@dataclass(frozen=True)
class CdfxDocument:
    """
    Summary:
        Parsed ASAM CDF 2.0 / 2.1 document result returned by
        :func:`parse_cdfx_file`.

    Args:
        path (str): Input path text recorded for provenance.
        label (str): Display label (usually filename basename).
        short_name (str): Document or tree ``<SHORT-NAME>``.
        category (str): Document ``<CATEGORY>`` (e.g. ``CDF20``, ``CDF21``).
        origin (CdfxOrigin): Normalized provenance from
            ``<SW-INSTANCE-TREE-ORIGIN>``.
        instances (Tuple[CdfxInstance, ...]): Extracted instances in document
            order; always empty when ``refused`` is ``True``.
        diagnostics (Tuple[str, ...]): Refusal reasons or collect-don't-abort
            per-instance/origin diagnostics.
        refused (bool): ``True`` when the file was rejected by security,
            filesystem, XML syntax, depth, size, or root-tag guards.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Built by :func:`parse_cdfx_file` and handed directly to
          :func:`cdfx_import_service.reconcile_cdfx_with_a2l`.

    Dependencies:
        Uses:
            - CdfxOrigin
            - CdfxInstance
        Used by:
            - parse_cdfx_file
            - cdfx_import_service.reconcile_cdfx_with_a2l
    """

    path: str = ""
    label: str = ""
    short_name: str = ""
    category: str = ""
    origin: CdfxOrigin = field(default_factory=CdfxOrigin)
    instances: Tuple[CdfxInstance, ...] = ()
    diagnostics: Tuple[str, ...] = ()
    refused: bool = False


def _local_tag(tag: str) -> str:
    """Strip any XML namespace prefix from an expat/ElementTree tag name."""
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _strip_controls(text: str) -> str:
    """Remove C0/DEL/C1 control chars and BiDi/zero-width format controls."""
    out: List[str] = []
    for ch in text:
        code = ord(ch)
        if (
            code < 0x20
            or code == 0x7F
            or (0x80 <= code <= 0x9F)
            or (0x200B <= code <= 0x200F)
            or (0x202A <= code <= 0x202E)
            or (0x2066 <= code <= 0x2069)
            or code == 0xFEFF
        ):
            continue
        out.append(ch)
    return "".join(out)


def normalize_origin_path(raw: str) -> Tuple[str, str, bool]:
    """
    Summary:
        Normalize a CDFX origin path purely as a string without touching the
        filesystem, handling Windows drives, POSIX paths, UNC shares, trailing
        slashes, control characters, and ``..`` traversal segments.

    Args:
        raw (str): Raw text from ``<SYMBOLIC-FILE>`` or ``<DATA-FILE>``.

    Returns:
        Tuple[str, str, bool]: ``(posix_path, basename, traversal_flagged)``
        where ``posix_path`` uses forward slashes and carries zero ``..``
        segments, ``basename`` is the terminal filename (or ``""`` when the
        path ends in a slash, UNC/drive root, or ``..``/``.``), and
        ``traversal_flagged`` is ``True`` if any ``..`` segment was present.

    Raises:
        None.

    Data Flow:
        - Strip C0/DEL/C1 control characters and surrounding whitespace.
        - Normalize backslashes to forward slashes and record trailing-slash
          status before lexical parsing.
        - Parse drive/UNC/root anchor via ``PureWindowsPath`` (pure string ops).
        - Collapse segments on a stack, neutralizing and flagging ``..``.
        - Reassemble POSIX path and derive safe basename.

    Dependencies:
        Uses:
            - _strip_controls
            - pathlib.PureWindowsPath
        Used by:
            - _extract_origin

    Example:
        >>> normalize_origin_path(r"C:\\Cal\\Release\\demo.a2l")
        ('C:/Cal/Release/demo.a2l', 'demo.a2l', False)
    """
    cleaned = _strip_controls(raw or "").strip()
    if not cleaned:
        return "", "", False

    slash_norm = cleaned.replace("\\", "/")
    trailing_slash = slash_norm.endswith("/")
    trailing_dot = slash_norm == "." or slash_norm.endswith("/.")

    win = PureWindowsPath(slash_norm)
    drive = win.drive.replace("\\", "/")
    has_root = bool(win.root)

    if drive and has_root:
        anchor = f"{drive}/"
        tail_parts = win.parts[1:]
    elif drive:
        anchor = drive
        tail_parts = win.parts[1:]
    elif has_root:
        anchor = "/"
        tail_parts = win.parts[1:]
    else:
        anchor = ""
        tail_parts = win.parts

    stack: List[str] = []
    traversal_flagged = False
    ended_on_dot = False
    for segment in tail_parts:
        if not segment or segment in ("/", "\\"):
            continue
        if segment == "..":
            traversal_flagged = True
            ended_on_dot = True
            if stack:
                stack.pop()
            continue
        if segment == ".":
            ended_on_dot = True
            continue
        ended_on_dot = False
        stack.append(segment)

    if stack:
        posix_path = anchor + "/".join(stack)
    else:
        posix_path = anchor

    if trailing_slash or trailing_dot or ended_on_dot or not stack:
        basename = ""
    else:
        basename = stack[-1]

    return posix_path, basename, traversal_flagged


def _refused_document(
    path_text: str,
    label: str,
    reason: str,
) -> CdfxDocument:
    """Construct a fail-closed refused :class:`CdfxDocument`."""
    return CdfxDocument(
        path=path_text,
        label=label,
        short_name="",
        category="",
        origin=CdfxOrigin(),
        instances=(),
        diagnostics=(reason,),
        refused=True,
    )


def _read_regular_file_bounded(
    raw_path: Union[str, Path],
    max_bytes: int,
) -> Tuple[Optional[bytes], str, str, Optional[str]]:
    """
    Summary:
        Validate a ``.cdfx`` path and read its bytes safely via ``os.lstat``,
        ``O_NOFOLLOW``, ``os.fstat``, and a TOCTOU-safe bounded chunk loop.

    Args:
        raw_path (Union[str, Path]): Candidate path to the ``.cdfx`` file.
        max_bytes (int): Positive byte ceiling enforced both on ``st_size`` and
            while reading chunks (stops at ``max_bytes + 1``).

    Returns:
        Tuple[Optional[bytes], str, str, Optional[str]]:
        ``(raw_bytes, path_text, label, error_reason)``. On refusal,
        ``raw_bytes`` is ``None`` and ``error_reason`` carries a human-readable
        diagnostic without leaking file payload bytes.

    Raises:
        None.

    Data Flow:
        - Convert ``raw_path`` via ``os.fspath``, rejecting empty or NUL paths.
        - Call ``os.lstat`` first to reject symlinks and non-regular files
          (including FIFOs before ``os.open`` can block).
        - Open once with ``O_RDONLY | O_NOFOLLOW``, verify ``S_ISREG`` and
          ``st_size <= max_bytes`` on the open file descriptor.
        - Read bounded chunks up to ``max_bytes + 1`` bytes and refuse if the
          stream grew past ``max_bytes``.

    Dependencies:
        Uses:
            - os.lstat / os.open / os.fstat / os.read / os.close
            - stat.S_ISLNK / stat.S_ISREG
        Used by:
            - parse_cdfx_file
    """
    try:
        raw_text = os.fspath(raw_path)
    except TypeError:
        return None, "", "", "CDFX path must be a str or os.PathLike value."
    if not isinstance(raw_text, str):
        return None, "", "", "CDFX path must decode to a string path."

    stripped = raw_text.strip()
    if not stripped:
        return None, "", "", "CDFX path is empty — refusing to read."
    if "\x00" in raw_text:
        return None, stripped, "", "CDFX path contains an embedded NUL byte — refused."

    path_obj = Path(stripped)
    label = path_obj.name or stripped

    try:
        lst = os.lstat(path_obj)
    except (OSError, ValueError) as exc:
        return (
            None,
            stripped,
            label,
            f"Cannot access CDFX file ({type(exc).__name__}: {exc}).",
        )

    if stat.S_ISLNK(lst.st_mode):
        return (
            None,
            stripped,
            label,
            f"CDFX path is a symbolic link — symlinks are refused ({label}).",
        )
    if not stat.S_ISREG(lst.st_mode):
        return (
            None,
            stripped,
            label,
            f"CDFX path is not a regular file — refused ({label}).",
        )

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path_obj, open_flags)
    except (OSError, ValueError) as exc:
        return (
            None,
            stripped,
            label,
            f"Cannot open CDFX file safely ({type(exc).__name__}: {exc}).",
        )

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return (
                None,
                stripped,
                label,
                f"Opened CDFX descriptor is not a regular file — refused ({label}).",
            )
        if fst.st_size > max_bytes:
            return (
                None,
                stripped,
                label,
                f"CDFX file exceeds size limit ({fst.st_size} > {max_bytes} bytes).",
            )

        chunks: List[bytes] = []
        total = 0
        cap = max_bytes + 1
        while total < cap:
            to_read = min(_READ_CHUNK_BYTES, cap - total)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            return (
                None,
                stripped,
                label,
                f"CDFX file grew past size limit (> {max_bytes} bytes) during read.",
            )
        return b"".join(chunks), stripped, label, None
    except (OSError, ValueError) as exc:
        return (
            None,
            stripped,
            label,
            f"Failed while reading CDFX file ({type(exc).__name__}: {exc}).",
        )
    finally:
        os.close(fd)


def _parse_xml_single_pass(
    raw_bytes: bytes,
    max_depth: int,
) -> Tuple[ET.Element, Dict[int, int]]:
    """
    Summary:
        Parse raw CDFX XML bytes in a single pass with expat driving
        ``ElementTree.TreeBuilder``, enforcing DTD/entity prohibition, nesting
        depth limits, and ``<SW-INSTANCE>`` line-number capture.

    Args:
        raw_bytes (bytes): Raw XML payload (UTF-8, UTF-16, or XML-declared
            encoding decoded natively by expat).
        max_depth (int): Maximum permitted element nesting depth.

    Returns:
        Tuple[ET.Element, Dict[int, int]]: ``(root_element, instance_lines)``
        where ``instance_lines`` maps ``id(element)`` to the 1-based XML line
        number for every ``<SW-INSTANCE>`` element.

    Raises:
        _CdfxSecurityError: When any DOCTYPE, ENTITY, unparsed entity,
            NOTATION, or external entity construct is encountered.
        _CdfxDepthError: When element nesting depth exceeds ``max_depth``.
        expat.ExpatError: When the XML document is malformed or empty.

    Data Flow:
        - Create ``expat.ParserCreate(namespace_separator="}")`` with
          ``buffer_text = True`` and an ``ET.TreeBuilder``.
        - Wire all five DTD/entity handlers to raise :class:`_CdfxSecurityError`.
        - Track nesting depth on start/end tags and record ``CurrentLineNumber``
          for every ``SW-INSTANCE`` start element.
        - Feed ``raw_bytes`` in one ``Parse(..., True)`` call and close the
          builder to obtain the root element.

    Dependencies:
        Uses:
            - xml.parsers.expat.ParserCreate
            - xml.etree.ElementTree.TreeBuilder
            - _local_tag
        Used by:
            - parse_cdfx_file
    """
    builder = ET.TreeBuilder()
    parser = expat.ParserCreate(namespace_separator="}")
    parser.buffer_text = True
    depth = 0
    instance_lines: Dict[int, int] = {}

    def _reject_doctype(*_args: object) -> None:
        raise _CdfxSecurityError(
            "Security refusal: XML <!DOCTYPE> declaration is forbidden in CDFX input."
        )

    def _reject_entity(*_args: object) -> None:
        raise _CdfxSecurityError(
            "Security refusal: XML <!ENTITY> declaration is forbidden in CDFX input."
        )

    def _reject_unparsed_entity(*_args: object) -> None:
        raise _CdfxSecurityError(
            "Security refusal: XML unparsed ENTITY declaration is forbidden in CDFX input."
        )

    def _reject_notation(*_args: object) -> None:
        raise _CdfxSecurityError(
            "Security refusal: XML <!NOTATION> declaration is forbidden in CDFX input."
        )

    def _reject_external_entity(*_args: object) -> int:
        raise _CdfxSecurityError(
            "Security refusal: XML external entity reference is forbidden in CDFX input."
        )

    def _start_element(name: str, attrs: Dict[str, str]) -> None:
        nonlocal depth
        depth += 1
        if depth > max_depth:
            raise _CdfxDepthError(
                f"XML nesting depth exceeds maximum allowed ({max_depth})."
            )
        elem = builder.start(name, attrs)
        if _local_tag(name) == "SW-INSTANCE":
            instance_lines[id(elem)] = int(parser.CurrentLineNumber)

    def _end_element(name: str) -> None:
        nonlocal depth
        depth -= 1
        builder.end(name)

    def _char_data(data: str) -> None:
        builder.data(data)

    parser.StartDoctypeDeclHandler = _reject_doctype
    parser.EntityDeclHandler = _reject_entity
    parser.UnparsedEntityDeclHandler = _reject_unparsed_entity
    parser.NotationDeclHandler = _reject_notation
    parser.ExternalEntityRefHandler = _reject_external_entity
    parser.StartElementHandler = _start_element
    parser.EndElementHandler = _end_element
    parser.CharacterDataHandler = _char_data

    parser.Parse(raw_bytes, True)
    root = builder.close()
    if root is None:
        raise expat.ExpatError("Empty XML document (no root element).")
    return root, instance_lines


def _find_child(elem: ET.Element, local_name: str) -> Optional[ET.Element]:
    """Return the first direct child of ``elem`` matching ``local_name``."""
    for child in elem:
        if _local_tag(child.tag) == local_name:
            return child
    return None


def _child_text(elem: ET.Element, local_name: str) -> str:
    """Return trimmed text of the first direct child matching ``local_name``."""
    child = _find_child(elem, local_name)
    if child is None:
        return ""
    return (child.text or "").strip()


def _child_itertext(elem: ET.Element, local_name: str) -> str:
    """Return joined, trimmed text of the first direct child (handles nested L-4/P)."""
    child = _find_child(elem, local_name)
    if child is None:
        return ""
    return "".join(child.itertext()).strip()


def _collect_vg_values(
    vg_el: ET.Element,
    *,
    preserve_vt_whitespace: bool,
) -> Tuple[List[str], bool]:
    """Collect ``<V>``/``<VF>``/``<VT>`` values inside a ``<VG>`` container."""
    vals: List[str] = []
    saw_elem = False
    for child in vg_el:
        tag = _local_tag(child.tag)
        if tag in ("V", "VF"):
            txt = (child.text or "").strip()
            if txt:
                vals.append(txt)
                saw_elem = True
        elif tag == "VT":
            raw = child.text or ""
            if preserve_vt_whitespace:
                vals.append(raw)
                saw_elem = True
            else:
                txt = raw.strip()
                if txt:
                    vals.append(txt)
                    saw_elem = True
        elif tag == "VG":
            nested_vals, nested_saw = _collect_vg_values(
                child,
                preserve_vt_whitespace=preserve_vt_whitespace,
            )
            vals.extend(nested_vals)
            saw_elem = saw_elem or nested_saw
    return vals, saw_elem


def _extract_values_phys(
    phys_el: Optional[ET.Element],
    *,
    preserve_vt_whitespace: bool = False,
) -> Tuple[Tuple[str, ...], Tuple[Tuple[str, ...], ...], bool]:
    """
    Summary:
        Extract physical values from ``<SW-VALUES-PHYS>`` across ``<V>``,
        ``<VF>``, ``<VT>``, and ``<VG>`` child elements.

    Args:
        phys_el (Optional[ET.Element]): ``<SW-VALUES-PHYS>`` element, or
            ``None`` when absent.
        preserve_vt_whitespace (bool): When ``True`` (for ``ASCII`` instances),
            keep ``<VT>`` text verbatim including empty/space strings.

    Returns:
        Tuple[Tuple[str, ...], Tuple[Tuple[str, ...], ...], bool]:
        ``(flat_values, vg_rows, has_value_content)``.

    Raises:
        None.

    Data Flow:
        - Walk direct children of ``<SW-VALUES-PHYS>`` in document order.
        - Collect scalar ``<V>``/``<VF>``/``<VT>`` entries directly into
          ``flat_values``.
        - Collect ``<VG>`` groups into both ``flat_values`` and ``vg_rows``.

    Dependencies:
        Uses:
            - _local_tag
            - _collect_vg_values
        Used by:
            - _extract_axes
            - _extract_instance
    """
    if phys_el is None:
        return (), (), False
    flat: List[str] = []
    rows: List[Tuple[str, ...]] = []
    saw_elem = False
    for child in phys_el:
        tag = _local_tag(child.tag)
        if tag in ("V", "VF"):
            txt = (child.text or "").strip()
            if txt:
                flat.append(txt)
                saw_elem = True
        elif tag == "VT":
            raw = child.text or ""
            if preserve_vt_whitespace:
                flat.append(raw)
                saw_elem = True
            else:
                txt = raw.strip()
                if txt:
                    flat.append(txt)
                    saw_elem = True
        elif tag == "VG":
            row_vals, row_saw = _collect_vg_values(
                child,
                preserve_vt_whitespace=preserve_vt_whitespace,
            )
            if row_vals:
                flat.extend(row_vals)
                rows.append(tuple(row_vals))
            saw_elem = saw_elem or row_saw
    return tuple(flat), tuple(rows), saw_elem


def _extract_origin(root: ET.Element) -> CdfxOrigin:
    """
    Summary:
        Locate the first ``<SW-INSTANCE-TREE-ORIGIN>`` element and normalize its
        ``<SYMBOLIC-FILE>`` and ``<DATA-FILE>`` paths purely as strings.

    Args:
        root (ET.Element): Parsed ``<MSRSW>`` root element.

    Returns:
        CdfxOrigin: Normalized provenance metadata; empty fields when absent.

    Raises:
        None.

    Data Flow:
        - Search ``root`` in document order for ``SW-INSTANCE-TREE-ORIGIN``.
        - Normalize ``SYMBOLIC-FILE`` and ``DATA-FILE`` via
          :func:`normalize_origin_path`.

    Dependencies:
        Uses:
            - _local_tag
            - _child_text
            - normalize_origin_path
        Used by:
            - parse_cdfx_file
    """
    for elem in root.iter():
        if _local_tag(elem.tag) == "SW-INSTANCE-TREE-ORIGIN":
            sym_raw = _strip_controls(_child_text(elem, "SYMBOLIC-FILE")).strip()
            dat_raw = _strip_controls(_child_text(elem, "DATA-FILE")).strip()
            sym_posix, sym_name, sym_trav = normalize_origin_path(sym_raw)
            dat_posix, dat_name, dat_trav = normalize_origin_path(dat_raw)
            return CdfxOrigin(
                symbolic_file_raw=sym_raw,
                symbolic_file_posix=sym_posix,
                symbolic_file_name=sym_name,
                data_file_raw=dat_raw,
                data_file_posix=dat_posix,
                data_file_name=dat_name,
                traversal_flagged=(sym_trav or dat_trav),
            )
    return CdfxOrigin()


def _extract_axes(
    inst_el: ET.Element,
) -> Tuple[Optional[CdfxAxisData], Optional[CdfxAxisData]]:
    """Extract X (first) and Y (second) ``<SW-AXIS-CONT>`` definitions."""
    conts = _find_child(inst_el, "SW-AXIS-CONTS")
    if conts is None:
        return None, None
    axes: List[CdfxAxisData] = []
    for child in conts:
        if _local_tag(child.tag) != "SW-AXIS-CONT":
            continue
        cat = _child_text(child, "CATEGORY").upper()
        unit = _child_text(child, "UNIT-DISPLAY-NAME")
        inst_ref = _child_text(child, "SW-INSTANCE-REF")
        phys = _find_child(child, "SW-VALUES-PHYS")
        pts, _rows, _saw = _extract_values_phys(phys, preserve_vt_whitespace=False)
        axes.append(
            CdfxAxisData(
                category=cat,
                unit=unit,
                points=pts,
                instance_ref=inst_ref,
            )
        )
    axis_x = axes[0] if len(axes) >= 1 else None
    axis_y = axes[1] if len(axes) >= 2 else None
    return axis_x, axis_y


def _extract_flags(inst_el: ET.Element) -> Tuple[str, ...]:
    """Extract calibration flags from ``<SW-CS-FLAGS>``."""
    flags_el = _find_child(inst_el, "SW-CS-FLAGS")
    if flags_el is None:
        return ()
    flags: List[str] = []
    for child in flags_el:
        if _local_tag(child.tag) in ("SW-CS-FLAG", "FLAG"):
            txt = (child.text or "").strip()
            if txt:
                flags.append(txt)
    return tuple(flags)


def _extract_history(inst_el: ET.Element) -> Tuple[CdfxHistoryEntry, ...]:
    """Extract calibration history records from ``<SW-CS-HISTORY>``."""
    hist_el = _find_child(inst_el, "SW-CS-HISTORY")
    if hist_el is None:
        return ()
    entries: List[CdfxHistoryEntry] = []
    for child in hist_el:
        if _local_tag(child.tag) not in ("CS-ENTRY", "SW-CS-HISTORY-ENTRY"):
            continue
        author = _child_text(child, "CSUS") or _child_text(child, "AUTHOR")
        entries.append(
            CdfxHistoryEntry(
                date=_child_text(child, "DATE"),
                author=author,
                state=_child_text(child, "STATE"),
                remark=_child_itertext(child, "REMARK"),
            )
        )
    return tuple(entries)


def _extract_instance(
    inst_el: ET.Element,
    line_no: int,
) -> Tuple[CdfxInstance, Optional[str]]:
    """
    Summary:
        Convert one ``<SW-INSTANCE>`` element into a :class:`CdfxInstance` plus
        an optional collect-don't-abort diagnostic.

    Args:
        inst_el (ET.Element): Parsed ``<SW-INSTANCE>`` XML element.
        line_no (int): 1-based XML line number of the element's start tag.

    Returns:
        Tuple[CdfxInstance, Optional[str]]: Extracted instance and an optional
        document-level diagnostic string when unsupported category or missing
        value content occurred.

    Raises:
        None.

    Data Flow:
        - Read identity, category, feature, variant, axes, flags, and history.
        - Classify category against :data:`CDFX_SUPPORTED_CATEGORIES`, emitting
          ``UNSUPPORTED`` and a diagnostic for ``STRUCTURE``, ``BLOB``, or
          unknown categories.
        - Extract physical values from ``<SW-VALUE-CONT>/<SW-VALUES-PHYS>``
          (falling back to ``axis_x.points`` for standalone ``COM_AXIS``) and
          flag missing value content without aborting sibling instances.

    Dependencies:
        Uses:
            - _child_text / _child_itertext / _find_child
            - _extract_values_phys / _extract_axes / _extract_flags / _extract_history
        Used by:
            - parse_cdfx_file
    """
    short_name = _child_text(inst_el, "SHORT-NAME")
    long_name = _child_itertext(inst_el, "LONG-NAME")
    raw_category = _child_text(inst_el, "CATEGORY").upper()
    feature_ref = _child_text(inst_el, "SW-FEATURE-REF")
    variant_id = _child_text(inst_el, "SW-VARIANT") or _child_text(
        inst_el, "SW-VARIANT-REF"
    )
    axis_x, axis_y = _extract_axes(inst_el)
    flags = _extract_flags(inst_el)
    history = _extract_history(inst_el)

    val_cont = _find_child(inst_el, "SW-VALUE-CONT")
    if val_cont is None:
        variants_el = _find_child(inst_el, "SW-INSTANCE-PROPS-VARIANTS")
        first_variant = (
            _find_child(variants_el, "SW-INSTANCE-PROPS-VARIANT")
            if variants_el is not None
            else None
        )
        if first_variant is not None:
            if not variant_id:
                variant_id = _child_text(first_variant, "SHORT-NAME")
            val_cont = _find_child(first_variant, "SW-VALUE-CONT")
            if axis_x is None and axis_y is None:
                axis_x, axis_y = _extract_axes(first_variant)
            if not flags:
                flags = _extract_flags(first_variant)
            if not history:
                history = _extract_history(first_variant)
    unit = _child_text(val_cont, "UNIT-DISPLAY-NAME") if val_cont is not None else ""
    phys_el = _find_child(val_cont, "SW-VALUES-PHYS") if val_cont is not None else None

    diag_parts: List[str] = []
    if not short_name:
        diag_parts.append("Missing <SHORT-NAME> element")

    if raw_category in CDFX_SUPPORTED_CATEGORIES:
        category = raw_category
    else:
        category = CDFX_UNSUPPORTED_CATEGORY
        if raw_category:
            diag_parts.append(f"Unsupported CDFX category '{raw_category}'")
        else:
            diag_parts.append("Missing <CATEGORY> element")

    preserve_vt = category == "ASCII"
    values, value_rows, has_value_content = _extract_values_phys(
        phys_el,
        preserve_vt_whitespace=preserve_vt,
    )

    if category == "COM_AXIS" and not has_value_content and axis_x is not None and axis_x.points:
        values = axis_x.points
        has_value_content = True
        if not unit and axis_x.unit:
            unit = axis_x.unit

    if category != CDFX_UNSUPPORTED_CATEGORY and not has_value_content:
        diag_parts.append("Missing value content in <SW-VALUE-CONT>")

    parse_diag = "; ".join(diag_parts)
    doc_diag: Optional[str] = None
    if parse_diag:
        ident = short_name or "<unnamed>"
        doc_diag = f"Line {line_no} ({ident}): {parse_diag}"

    instance = CdfxInstance(
        short_name=short_name,
        long_name=long_name,
        category=category,
        feature_ref=feature_ref,
        variant_id=variant_id,
        unit=unit,
        values=values,
        axis_x=axis_x,
        axis_y=axis_y,
        flags=flags,
        history=history,
        line_no=line_no,
        parse_diagnostic=parse_diag,
        value_rows=value_rows,
    )
    return instance, doc_diag


def parse_cdfx_file(
    raw_path: Union[str, Path],
    *,
    max_bytes: int = DEFAULT_CDFX_MAX_BYTES,
    max_depth: int = DEFAULT_CDFX_MAX_DEPTH,
) -> CdfxDocument:
    """
    Summary:
        Parse an ASAM CDF 2.0 / 2.1 ``.cdfx`` file into a :class:`CdfxDocument`
        with full security hardening (no symlinks, regular files only, bounded
        read, DTD/XXE/entity rejection, nesting depth cap, and ``<MSRSW>`` root
        enforcement).

    Args:
        raw_path (Union[str, Path]): Path to the input ``.cdfx`` file.
        max_bytes (int): Maximum allowed file size in bytes (must be ``> 0``;
            default 32 MiB).
        max_depth (int): Maximum allowed XML element nesting depth (must satisfy
            ``0 < max_depth <= 256``; default 64).

    Returns:
        CdfxDocument: Parsed calibration document with origin metadata,
        instances, and collect-don't-abort diagnostics. On any filesystem,
        security, depth, size, syntax, or root-element violation, returns a
        refused document (``refused=True``, ``instances=()``) without raising.

    Raises:
        None: All input, filesystem, security, and XML failures are returned as
        refused :class:`CdfxDocument` payloads.

    Data Flow:
        - Validate ``max_bytes`` and ``max_depth`` bounds.
        - Read the file through :func:`_read_regular_file_bounded` (``lstat``,
          ``O_NOFOLLOW``, ``fstat`` ``S_ISREG``, bounded chunk read).
        - Parse XML in a single pass via :func:`_parse_xml_single_pass` with all
          five DTD/entity rejection handlers, depth guard, and line capture.
        - Verify ``<MSRSW>`` root element, extract document metadata and
          normalized origin, then walk all ``<SW-INSTANCE>`` nodes collecting
          per-instance diagnostics without aborting sibling instances.

    Dependencies:
        Uses:
            - _read_regular_file_bounded
            - _parse_xml_single_pass
            - _extract_origin
            - _extract_instance
        Used by:
            - cdfx_import_service.reconcile_cdfx_with_a2l
            - Wave 3 CDFX Import TUI (Inc 6)

    Example:
        >>> doc = parse_cdfx_file("nonexistent.cdfx")
        >>> doc.refused
        True
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        return _refused_document(
            "",
            "",
            f"Invalid max_bytes={max_bytes!r}: must be a positive integer.",
        )
    if (
        isinstance(max_depth, bool)
        or not isinstance(max_depth, int)
        or max_depth <= 0
        or max_depth > _MAX_ALLOWED_DEPTH
    ):
        return _refused_document(
            "",
            "",
            f"Invalid max_depth={max_depth!r}: must satisfy 0 < max_depth <= {_MAX_ALLOWED_DEPTH}.",
        )

    raw_bytes, path_text, label, io_error = _read_regular_file_bounded(
        raw_path, max_bytes
    )
    if io_error is not None or raw_bytes is None:
        return _refused_document(path_text, label, io_error or "Unable to read CDFX file.")

    try:
        root, instance_lines = _parse_xml_single_pass(raw_bytes, max_depth)
    except _CdfxSecurityError as exc:
        return _refused_document(path_text, label, str(exc))
    except _CdfxDepthError as exc:
        return _refused_document(path_text, label, str(exc))
    except (expat.ExpatError, ValueError) as exc:
        return _refused_document(
            path_text,
            label,
            f"Malformed CDFX XML ({type(exc).__name__}: {exc}).",
        )

    root_local = _local_tag(root.tag)
    if root_local != "MSRSW":
        return _refused_document(
            path_text,
            label,
            f"Unexpected CDFX root element <{root_local}>; expected <MSRSW>.",
        )

    doc_short_name = _child_text(root, "SHORT-NAME")
    doc_category = _child_text(root, "CATEGORY")
    origin = _extract_origin(root)

    diagnostics: List[str] = []
    if origin.traversal_flagged:
        diagnostics.append(
            "Origin path contained parent-directory traversal ('..') segments that were neutralized."
        )

    instances: List[CdfxInstance] = []
    for elem in root.iter():
        if _local_tag(elem.tag) != "SW-INSTANCE":
            continue
        line_no = instance_lines.get(id(elem), 0)
        inst, inst_diag = _extract_instance(elem, line_no)
        instances.append(inst)
        if inst_diag:
            diagnostics.append(inst_diag)

    return CdfxDocument(
        path=path_text,
        label=label,
        short_name=doc_short_name,
        category=doc_category,
        origin=origin,
        instances=tuple(instances),
        diagnostics=tuple(diagnostics),
        refused=False,
    )
