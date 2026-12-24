"""
Change service — the v2 (`s19app-changeset`) Patch Editor orchestration layer.

This module is the batch-07 E3a evolution of ``services/cdfx_service.py``
(LLR-003.4): it owns one in-memory v2 :class:`~s19_app.tui.changes.model.
ChangeDocument` and sequences every ``changes``-package call the consolidated
Patch Editor needs — entry add / edit / remove for **both** entry kinds
(``"string"`` / ``"bytes"``), v2 JSON load / save (``read_change_document`` /
``write_change_document``), validation (collision rule + image containment),
apply (``apply_change_document``) with the LLR-002.7 save-back flow
(``save_patched_image``), and the LLR-004.5 run-checks surface through the
``check_runner`` seam — filled by the real E4 engine
(``changes.check.run_check_document``) since increment E4, still injectable
for tests.

The retired parameter-by-name methods and the selective-``.cdfx`` export of
``CdfxService`` deliberately do not exist here (HLR-003 statement 2); the
``cdfx_service.py`` file itself was deleted at increment E3b.

This module imports stdlib + the parse layer (``a2l``) + the ``changes``
package + ``validation.model`` + ``color_policy`` + ``workspace`` only —
**no Textual import** (service-layer contract; the screen and ``app.py``
stay presentational, constraint C-7; verified by the subprocess-isolated
probe in ``tests/test_checks_engine.py``, F-Q-07).
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from ...validation.model import ValidationIssue, ValidationSeverity
from ..a2l import encode_physical_to_raw_bytes
from ..changes import (
    CHG_COLLISION,
    CHG_SYMBOL_UNRESOLVED,
    CHG_SYMBOL_VALUE,
    ChangeDocument,
    ChangeEntry,
    ChangeSummary,
    DEFAULT_CHANGE_FILE_NAME,
    DISPOSITION_APPLIED,
    DISPOSITION_BLOCKED,
    FORMAT_ID,
    FORMAT_VERSION,
    apply_change_document,
    classify_containment,
    collision_issues,
    read_change_document,
    save_patched_image,
    serialize_change_document,
    verify_written_image,
    write_change_document,
)
from ..a2l_definition import (
    Definition,
    Encoded,
    Refusal,
    decode_definition,
    encode_definition,
)
from ..changes.check import run_check_document
from ..changes.io import (
    CHG_FUNNEL_CONTRACT,
    CHG_FUNNEL_DEFAULT_MISSING,
    CHG_FUNNEL_DUPLICATE,
    CHG_FUNNEL_QUOTA,
    CHG_FUNNEL_STALE_META,
    _encode_entry,
    parse_change_document,
)
from ..changes.model import (
    CHECK_AGGREGATE_KEYS,
    FUNNEL_MODES,
    is_safe_funnel_value,
    validate_funnel_value,
)
from ..color_policy import css_class_for_severity
from ..definition_sheet import StagedOverlay, name_echo
from ..patch_raw_packer import _sanitize_raw_token
from ..workspace import PlacementResult
from .cdfx_import_service import validate_patch_document_against_a2l
from .flow_model import (
    FUNNEL_MAX_ENTRIES,
    FUNNEL_NAME_RE,
    FUNNEL_VALUE_MAX_LEN,
    substitute_funnel,
)

#: Funnel issue codes recomputed live by :meth:`ChangeService._refresh_funnel_issues`.
_FUNNEL_RECOMPUTED_CODES: frozenset[str] = frozenset(
    {
        CHG_FUNNEL_DEFAULT_MISSING,
        CHG_FUNNEL_DUPLICATE,
        CHG_FUNNEL_QUOTA,
        CHG_FUNNEL_CONTRACT,
    }
)

#: The two v2 entry kinds (LLR-001.2 wire field ``type``).
ENTRY_KIND_STRING = "string"
ENTRY_KIND_BYTES = "bytes"

#: Check-result token → severity for the LLR-004.5 row colouring. ``pass``
#: maps to OK (``sev-ok`` — the Phase-3 colour-policy decision), ``fail`` to
#: ERROR (``sev-error``), ``uncheckable`` to WARNING (``sev-warning``).
_CHECK_RESULT_SEVERITY: Dict[str, ValidationSeverity] = {
    "pass": ValidationSeverity.OK,
    "fail": ValidationSeverity.ERROR,
    "uncheckable": ValidationSeverity.WARNING,
}

#: The batch-48 check-glyph vocabulary (LLR-077.3) — a CLOSED 4-token set.
#: Author-controlled constants; no file-derived text ever reaches a glyph
#: (LLR-077.6). The render styles live at the render boundary
#: (``screens_directionb._GLYPH_STYLE``); ``test_tui_patch_glyphs.py``
#: asserts the two maps stay total over each other.
GLYPH_PASS = "✓"
GLYPH_FAIL = "✗"
GLYPH_UNCHECKABLE = "◐"
#: No check result is current for the live document AND the live image —
#: the honest degradation of LLR-077.2's provenance stamp, and the state of
#: every row before any run.
GLYPH_NO_RESULT = "·"

#: Check-result token → glyph. An UNRECOGNISED token maps to
#: :data:`GLYPH_UNCHECKABLE`, mirroring ``_CHECK_RESULT_SEVERITY``'s
#: WARNING default rather than inventing a second policy (LLR-077.3).
_CHECK_RESULT_GLYPH: Dict[str, str] = {
    "pass": GLYPH_PASS,
    "fail": GLYPH_FAIL,
    "uncheckable": GLYPH_UNCHECKABLE,
}

#: How many byte tokens an entries-table value cell shows before eliding.
_ROW_BYTES_PREVIEW = 8

#: Maximum depth of the change-set undo history (US-068a / LLR-068a.1). Each
#: document-mutating operation pushes ONE deep-copy snapshot; the stack evicts
#: its oldest entry past this bound so a long editing session cannot grow the
#: history without limit (risk R-B). Value assumed (Phase-3 flag): 20 change-
#: set-level (not keystroke-level) snapshots is ample for interactive editing.
_HISTORY_MAX = 20

#: The keys of :meth:`ChangeService.history_depths` in canonical order — the
#: history strip's data contract (LLR-081.1). ``back`` / ``forward`` are the
#: number of steps ``undo`` / ``redo`` can actually take from here; ``bound`` is
#: :data:`_HISTORY_MAX`, published so the strip can show the depth AGAINST the
#: limit without importing the constant.
HISTORY_DEPTH_KEYS: tuple[str, ...] = ("back", "forward", "bound")


def save_back_status_suffix(
    applied: Sequence[int], not_applied: Sequence[int]
) -> str:
    """
    Summary:
        Render the save-back status suffix naming the entries the saved
        image holds and each entry that had not been applied before the
        save (HLR-157 statement 3, PDR-UX-C6) — one clause per list,
        addresses as ``0x``-prefixed 8-digit uppercase hex in document
        order. Shared by :meth:`ChangeService.save_patched` (the service
        message) and ``app.py`` (the verify-suffixed final status line), so
        both surfaces name the same entries in the same words.

    Args:
        applied (Sequence[int]): Addresses applied before the save (the
            pre-save apply's entries still in the document), in document
            order.
        not_applied (Sequence[int]): Document entries never applied before
            the save (added after the last apply), in document order.

    Returns:
        str: ``" — 1 entry applied before this save (0x0000EB40)"``, with a
            ``"; includes N entries not applied before this save (...)"``
            clause appended when ``not_applied`` is non-empty. The em dash
            attaches the clause to the outcome word in the same status
            line; the not-applied clause follows the UX-C6 example wording.

    Example:
        >>> save_back_status_suffix((0xEB40,), ())
        ' — 1 entry applied before this save (0x0000EB40)'
        >>> save_back_status_suffix((), (0xEB40,))
        ' — 0 entries applied before this save; includes 1 entry not applied before this save (0x0000EB40)'
    """
    count = len(applied)
    head = (
        f"{count} {'entry' if count == 1 else 'entries'} "
        "applied before this save"
    )
    if count:
        head += " (" + ", ".join(f"0x{address:08X}" for address in applied) + ")"
    parts = [head]
    pending = len(not_applied)
    if pending:
        parts.append(
            f"includes {pending} "
            f"{'entry' if pending == 1 else 'entries'} not applied before "
            "this save ("
            + ", ".join(f"0x{address:08X}" for address in not_applied)
            + ")"
        )
    return " — " + "; ".join(parts)


class _SourceOverlayMap(Mapping):
    """
    Summary:
        Read-only view of the loaded image's memory map with every
        journaled address overlaid by its SOURCE byte (batch-99 HLR-157,
        LLR-157.4) — the "before" half of the Patch Editor's before/after
        strip. The journal holds exactly the addresses an apply wrote, so
        ``view[address]`` is the byte the image held before any apply —
        what the strip's ``was`` line must paint even on a repeated apply,
        when the live map already holds the entry's own bytes. Unjournaled
        addresses read through to the live map (they were never written,
        so the live byte IS the source byte).

    Args:
        live (Mapping[int, int]): The loaded image's live address-to-byte
            map (mutated by applies; never mutated here).
        journal (Dict[int, int]): The change service's journal
            (address -> source byte). Held by reference: the view is
            rebuilt per refresh, never retained across mutations.

    Returns:
        None: Mapping view.

    Data Flow:
        - ``__getitem__`` checks the journal first, then the live map.
        - ``__iter__`` / ``__len__`` delegate to the live map — every
          journaled address belongs to the image (the journal only records
          addresses the engine read), so the key set is the live one.

    Dependencies:
        Used by:
            - ChangeService.source_image_view
    """

    __slots__ = ("_live", "_journal")

    def __init__(
        self, live: Mapping[int, int], journal: Dict[int, int]
    ) -> None:
        self._live = live
        self._journal = journal

    def __getitem__(self, key: int) -> int:
        if key in self._journal:
            return self._journal[key]
        return self._live[key]

    def __iter__(self):
        return iter(self._live)

    def __len__(self) -> int:
        return len(self._live)


def parse_address(address_text: str) -> int:
    """
    Summary:
        Map a Patch Editor address input field to a non-negative integer
        memory address — the permissive **TUI-input grammar** of LLR-001.2
        (the strict ``0x``-string wire grammar lives in ``changes/io.py``).

    Args:
        address_text (str): The raw text of the address ``Input``. Accepts a
            ``0x``-prefixed hexadecimal literal or a plain decimal literal —
            ``int(text, 0)`` honours the prefix.

    Returns:
        int: The parsed non-negative integer memory address.

    Raises:
        ValueError: When ``address_text`` is blank, is not a valid integer
            literal, or is negative — the app reports it as a status message
            rather than crashing.

    Data Flow:
        - Strip the field, parse with base-0 so ``0x`` is honoured, reject a
          negative result before it reaches the entry model.

    Dependencies:
        Used by:
            - ChangeService.add_entry / edit_entry / remove_entry

    Example:
        >>> parse_address("0x100")
        256
        >>> parse_address("512")
        512
    """
    stripped = address_text.strip()
    if not stripped:
        raise ValueError("memory address must not be empty")
    address = int(stripped, 0)
    if address < 0:
        raise ValueError(f"memory address must be non-negative, got {address}")
    return address


def parse_new_bytes(bytes_text: str) -> list[int]:
    """
    Summary:
        Map a Patch Editor bytes input field to an ordered list of integer
        byte values — the hex-only **TUI-input grammar** of LLR-161.1
        (batch-99, amending batch-07 LLR-001.2: every token is base 16,
        ``0x`` optional; decimals are not accepted — P-16: a digit-only
        token read as decimal inside a hex dump applied the wrong byte).

    Args:
        bytes_text (str): The raw text of the bytes ``Input`` — a run of byte
            tokens separated by whitespace and/or commas. Each token is 1–2
            hex digits with an optional ``0x`` prefix (for example
            ``DE AD BE EF`` or ``0xDE AD``); the value is always base 16.

    Returns:
        list[int]: The parsed byte values in input order. The empty-run
            rejection is left to ``ChangeEntry.__post_init__`` so there is
            one authoritative byte-range rule; the ASCII 1–2 hex digit
            grammar already bounds every value to 0–255, so no value can
            fall outside the byte range.

    Raises:
        ValueError: When ``bytes_text`` holds a token that is not 1–2 ASCII
            hex digits with an optional ``0x`` prefix; the message names the
            token. A leading sign (``+F``, ``-1``) or non-ASCII digits
            (``１２``, ``٣٣``) never parse: ``int(token, 16)`` alone would
            admit them and ``-1`` would surface later as a ChangeEntry
            value-range refusal naming the value, not the token.

    Data Flow:
        - Split on commas and whitespace, drop empty tokens.
        - Accept a token only when ``re.fullmatch(r"(?:0[xX])?[0-9A-Fa-f]{1,2}",
          token)`` matches (ASCII only); anything else is refused with the
          token named. Only then parse base-16.

    Dependencies:
        Used by:
            - ChangeService.add_entry / edit_entry

    Example:
        >>> parse_new_bytes("0x01 AB 0xFF")
        [1, 171, 255]
        >>> parse_new_bytes("DE AD BE EF")
        [222, 173, 190, 239]
        >>> parse_new_bytes("100")
        Traceback (most recent call last):
            ...
        ValueError: invalid byte token '100' - every token is 1-2 hex digits
    """
    tokens = [tok for tok in bytes_text.replace(",", " ").split() if tok]
    values: list[int] = []
    for token in tokens:
        # The fullmatch is ASCII-only on purpose: int(token, 16) alone also
        # admits a sign (+F, -1), non-ASCII digits (１２, ٣٣) and 0x+F;
        # -1 would then slip through and be refused later by ChangeEntry
        # with a message naming the value instead of the token.
        if re.fullmatch(r"(?:0[xX])?[0-9A-Fa-f]{1,2}", token) is None:
            raise ValueError(
                f"invalid byte token {token!r} - every token is 1-2 hex "
                "digits with an optional 0x prefix; decimals are not accepted"
            )
        values.append(int(token, 16))
    return values


@dataclass(slots=True)
class ChangeActionResult:
    """
    Summary:
        The outcome of a change-service action — a short status message plus
        the ``ValidationIssue`` list the app surfaces on the status path
        (the ``CdfxActionResult`` pattern, evolved for the v2 flow).

    Args:
        message (str): A short human-readable summary of the action for the
            status line (kept brief — the log line view trims to 50 chars).
        issues (list[ValidationIssue]): Every finding the underlying
            ``changes``-package call produced or that the action surfaced.
            May be empty.
        ok (bool): ``True`` when the action completed without an
            ERROR-severity finding and without an outright refusal.

    Returns:
        None: Dataclass container.

    Data Flow:
        - Returned by the :class:`ChangeService` action methods.
        - ``app.py`` reads ``message`` for ``set_status`` and ``issues`` to
          render the finding list.

    Dependencies:
        Used by:
            - ChangeService.load / validate / save / save_patched /
              run_checks
            - app.py status wiring (``_report_change_result``)
    """

    message: str
    issues: list[ValidationIssue]
    ok: bool
    #: Inc 8 (E3A-10): encode notices of a stage, each already worded as a
    #: status line ``Patch Editor: <notice>``; kept apart from ``issues`` so
    #: the app prints them as lines of their own, not as issue lines.
    notices: tuple[str, ...] = ()


@dataclass(slots=True)
class ChangeEntryRow:
    """
    Summary:
        One display row of the Patch Editor entries table — the rendered
        view of a single v2 :class:`ChangeEntry` (LLR-003.1 columns: kind,
        address, value-or-bytes, status, linkage).

    Args:
        kind_text (str): The entry kind — ``"string"`` or ``"bytes"``.
        address_text (str): The start address as ``0x``-prefixed uppercase
            hex.
        value_text (str): The declared string value (string entry) or the
            elided hex byte preview (bytes entry).
        status_text (str): The containment status token, suffixed with
            `` / fault`` when an ERROR-severity declaration fault names the
            entry's address (the LLR-002.8 per-entry status arm).
        linkage_text (str): The informative linkage classification from the
            last apply summary, or ``"-"`` before any apply.
        check_glyph (str): The last check run's verdict for THIS entry
            (batch-48 LLR-077.1) — one token of the closed vocabulary
            :data:`GLYPH_PASS` / :data:`GLYPH_FAIL` / :data:`GLYPH_UNCHECKABLE`
            / :data:`GLYPH_NO_RESULT`. Defaults to :data:`GLYPH_NO_RESULT`, so
            the field is additive and breaks no caller. Rendered as the
            LEADING SPAN of the ``Kind`` cell — not as a sixth column
            (LLR-077.4).
        address (int): The entry's RAW start address (batch-48 LLR-080.3) —
            the before/after card's span origin. Carried as the ``int`` beside
            the ``0x``-formatted ``address_text`` because the card must index
            ``mem_map`` (an ``int``-keyed sparse dict), and re-parsing the
            display string would re-derive a datum the entry already holds.
            Defaults to ``0``, so the field is additive and breaks no caller.
        encoded_bytes (Tuple[int, ...]): The entry's resolved target byte run
            (batch-48 LLR-080.3) — the card's "after" bytes, and the span
            LENGTH that bounds its "before" read (``addressed_range`` uses the
            ENCODED length, LLR-001.5). Carried raw for the same reason as
            ``address``: ``value_text`` is an ELIDED preview
            (``.. (N bytes)``), so it is lossy and cannot reconstruct the run.
            Defaults to ``()``.
        symbol (Optional[str]): The entry's declared A2L symbol name when
            available, or ``None`` for address-only entries (R-PUX1-002,
            R-PUX1-012). Additive and defaulted so callers keep full
            compatibility while C-7 pure views can match staged entries by
            symbol without importing the ``changes`` or ``services`` layers.

    Note (batch-48 D-5 — why these ride the ROW and ``mem_map`` does not):
        ``address``/``encoded_bytes`` are per-ENTRY data that ``rows()``
        already holds while building each row, so a defaulted field reaches
        every ``refresh_entries`` call site free — the ``check_glyph``
        precedent (LLR-077.5). ``mem_map`` is per-IMAGE and is needed at
        row-SELECTION time, not refresh time, so it cannot ride here and is
        threaded as a panel parameter instead (LLR-080.2). That asymmetry is
        deliberate; do not "helpfully" move either one to match the other.

    Returns:
        None: Dataclass container.

    Dependencies:
        Used by:
            - ChangeService.rows
            - PatchEditorPanel.refresh_entries (the screen widget)
            - PatchEditorPanel._render_before_after_card (the card, via the
              retained row list — batch-48 LLR-080.3)
    """

    kind_text: str
    address_text: str
    value_text: str
    status_text: str
    linkage_text: str
    check_glyph: str = GLYPH_NO_RESULT
    address: int = 0
    encoded_bytes: Tuple[int, ...] = ()
    symbol: Optional[str] = None
    funnel_var: Optional[str] = None
    funnel_mode: Optional[str] = None
    funnel_default: Optional[str] = None
    funnel_unresolved: bool = False


@dataclass(slots=True)
class FunnelContractPreview:
    """Pure Textual-free preview of a candidate Funnel variable binding (US-PUX4)."""

    ok: bool
    request_seq: int
    index: int
    var_name: str
    mode: str
    default_value: Optional[str]
    emit_preview_line: str
    default_preview_line: str
    symbol_caution: str
    all_defaults: Tuple[Tuple[str, str], ...]
    name_ok: bool
    name_reason: str
    unique_ok: bool
    unique_reason: str
    quota_ok: bool
    quota_reason: str
    quota_used: int
    quota_limit: int
    roundtrip_ok: bool
    roundtrip_reason: str
    error: Optional[str]


@dataclass(slots=True)
class SymbolPickResult:
    """
    Summary:
        The outcome of one Patch Editor symbol-resolution attempt (batch-95
        change-5, LLR-141.2) — the picker's BACKEND carrier: the resolution /
        apply function the entry form composes. On success it carries the
        resolved bytes-form :class:`ChangeEntry` (the A2L tag name stamped as
        ``ChangeEntry.symbol``, the resolved address, the physical→raw
        encoded byte run); on refusal it carries ONE ERROR naming the symbol
        or the value limb, and ``entry`` stays ``None`` so the add never
        lands (0 entries added).

    Args:
        entry (Optional[ChangeEntry]): The resolved entry on success;
            ``None`` on refusal.
        issues (list[ValidationIssue]): On refusal exactly one ERROR-severity
            issue (``CHG-SYMBOL-UNRESOLVED`` / ``CHG-SYMBOL-VALUE``) whose
            message names the symbol; on success the non-fatal encode flags
            (value outside limits — the write PROCEEDS), possibly empty.

    Returns:
        None: Dataclass container.

    Data Flow:
        - Built by :func:`resolve_symbol_entry`; consumed by
          :meth:`ChangeService.add_symbol_entry` and by the Patch Editor
          entry form (the UI surface composes this backend; it renders the
          symbol column / picker list itself).

    Dependencies:
        Used by:
            - ChangeService.add_symbol_entry
    """

    entry: Optional[ChangeEntry]
    issues: List[ValidationIssue]

    @property
    def ok(self) -> bool:
        """Summary: ``True`` when the resolution produced an entry."""
        return self.entry is not None


def _symbol_issue(code: str, message: str) -> ValidationIssue:
    """Build one change-5 symbol finding — the ``changes`` artifact tag."""
    return ValidationIssue(
        code=code,
        severity=ValidationSeverity.ERROR,
        message=message,
        artifact="changes",
    )


def list_a2l_symbol_names(a2l_data: Optional[dict]) -> List[str]:
    """
    Summary:
        The sorted canonical tag names of the loaded A2L — the picker's list
        source (batch-95 LLR-141.2, the shipped name-index idiom of
        ``app.py::_build_a2l_name_index``).

    Args:
        a2l_data (Optional[dict]): The parsed A2L payload (``tags`` list), or
            ``None`` / empty when no A2L is loaded.

    Returns:
        List[str]: The sorted tag names; empty when no A2L is loaded (the
            UI limb: with no A2L the symbol input is absent — never a dead
            control — so this list staying empty is the honest signal).
    """
    names = {
        str(tag.get("name") or "").strip()
        for tag in (a2l_data or {}).get("tags") or []
        if isinstance(tag, dict) and str(tag.get("name") or "").strip()
    }
    return sorted(names)


def resolve_symbol_entry(
    symbol_text: str,
    value_text: str,
    a2l_data: Optional[dict],
    *,
    value_mode: str = "text",
) -> SymbolPickResult:
    """
    Summary:
        Resolve one Patch Editor symbol add (batch-95 change-5, LLR-141.2) —
        the picker backend: the operator's symbol + physical-unit value in,
        either a resolved bytes-form :class:`ChangeEntry` or a REFUSAL naming
        the symbol / the value limb out. The physical→raw conversion is the
        net-new encode of ``a2l.py::encode_physical_to_raw_bytes`` composed
        on the shipped COMPU_METHOD side tables (P-17).

    Args:
        symbol_text (str): The operator-typed / picked A2L tag name.
        value_text (str): The operator-typed value in PHYSICAL units —
            parsed as one decimal number (``float`` grammar); the encode
            refuses everything else named.
        a2l_data (Optional[dict]): The loaded A2L payload whose tag map +
            COMPU_METHOD / COMPU_TAB / RECORD_LAYOUT side tables resolve and
            convert the value. ``None`` / empty refuses named (no A2L — the
            UI limb keeps the symbol input absent in that state).
        value_mode (str): The target document's value mode; ``"codes"``
            refuses (a physical scalar has no meaning in a code-point
            document — the codes-mode limb).

    Returns:
        SymbolPickResult: ``entry`` + the out-of-limits WARNING flags on
            success; one ERROR issue naming the symbol / limb on refusal.

    Data Flow:
        - Blank / missing-A2L / unknown symbol / tag without address or
          length → ``CHG-SYMBOL-UNRESOLVED`` naming the symbol.
        - ``codes`` mode, non-numeric value, or an encode refusal
          (unknown conversion, non-integral / out-of-range raw, length
          drift, arrays, unsupported datatype) → ``CHG-SYMBOL-VALUE``
          naming the symbol + the limb.
        - Success → ``ChangeEntry("bytes", tag address, raw bytes,
          symbol=canonical tag name)``; the out-of-limits limb FLAGs become
          WARNING issues (proceed).

    Dependencies:
        Uses:
            - encode_physical_to_raw_bytes (a2l.py — the encode direction)
        Used by:
            - ChangeService.add_symbol_entry
    """
    symbol = symbol_text.strip()
    if not symbol:
        return SymbolPickResult(
            entry=None,
            issues=[
                _symbol_issue(
                    CHG_SYMBOL_UNRESOLVED,
                    "enter an A2L symbol to resolve - no symbol was given",
                )
            ],
        )
    if not a2l_data:
        return SymbolPickResult(
            entry=None,
            issues=[
                _symbol_issue(
                    CHG_SYMBOL_UNRESOLVED,
                    f"the symbol {symbol!r} cannot be resolved - no A2L is "
                    "loaded",
                )
            ],
        )
    lowered = symbol.lower()
    matches = [
        tag
        for tag in a2l_data.get("tags") or []
        if isinstance(tag, dict)
        and str(tag.get("name") or "").strip().lower() == lowered
    ]
    if not matches:
        return SymbolPickResult(
            entry=None,
            issues=[
                _symbol_issue(
                    CHG_SYMBOL_UNRESOLVED,
                    f"the symbol {symbol!r} is not declared in the loaded "
                    "A2L",
                )
            ],
        )
    tag = matches[0]
    canonical = str(tag.get("name") or "").strip()
    if tag.get("address") is None or tag.get("length") is None:
        return SymbolPickResult(
            entry=None,
            issues=[
                _symbol_issue(
                    CHG_SYMBOL_UNRESOLVED,
                    f"the symbol {canonical!r} resolves to a tag without an "
                    "address or length",
                )
            ],
        )
    if value_mode == "codes":
        return SymbolPickResult(
            entry=None,
            issues=[
                _symbol_issue(
                    CHG_SYMBOL_VALUE,
                    f"the symbol {canonical!r} cannot be added to a "
                    "'codes'-mode document - symbol values are physical "
                    "scalars, not code-point arrays",
                )
            ],
        )
    try:
        physical = float(value_text.strip())
    except (AttributeError, TypeError, ValueError):
        return SymbolPickResult(
            entry=None,
            issues=[
                _symbol_issue(
                    CHG_SYMBOL_VALUE,
                    f"the value {value_text.strip()!r} for symbol "
                    f"{canonical!r} is not a number - enter the value in "
                    "physical units",
                )
            ],
        )
    raw_bytes, encode_error, flags = encode_physical_to_raw_bytes(
        tag,
        physical,
        a2l_data.get("compu_methods_by_name"),
        a2l_data.get("compu_tabs_by_name"),
        a2l_data.get("record_layouts_by_name"),
    )
    if encode_error is not None or raw_bytes is None:
        return SymbolPickResult(
            entry=None,
            issues=[
                _symbol_issue(
                    CHG_SYMBOL_VALUE,
                    f"the value for symbol {canonical!r} was refused - "
                    f"{encode_error}",
                )
            ],
        )
    issues = [
        ValidationIssue(
            code=CHG_SYMBOL_VALUE,
            severity=ValidationSeverity.WARNING,
            message=flag,
            artifact="changes",
        )
        for flag in flags
    ]
    entry = ChangeEntry(
        ENTRY_KIND_BYTES,
        int(tag["address"]),
        raw_bytes,
        symbol=canonical,
    )
    return SymbolPickResult(entry=entry, issues=issues)


@dataclass(slots=True)
class CheckResultRow:
    """
    Summary:
        One display row of the Patch Editor check-results area — the
        LLR-004.5 per-entry rendering of a check run, coloured through
        ``css_class_for_severity``.

    Args:
        text (str): The rendered row — address range, expected / actual
            bytes, and the result token.
        css_class (str): The ``sev-*`` class for the row's result —
            ``sev-ok`` (pass), ``sev-error`` (fail), ``sev-warning``
            (uncheckable).

    Returns:
        None: Dataclass container.

    Dependencies:
        Used by:
            - ChangeService.check_rows
            - PatchEditorPanel.refresh_check_results (the screen widget)
    """

    text: str
    css_class: str


@dataclass(slots=True)
class CheckDisplayRow:
    """
    Summary:
        One grouped display row of the dedicated CHECKS screen (batch-49,
        LLR-084.2) — the address / expected / actual / result line plus the
        entry's ``address_start`` (for the hex peek), the ``sev-*`` class for
        the row's ``result``, and the entry's ``linkage_symbol`` carried
        apart from ``text``. Distinct from the flat :class:`CheckResultRow`
        the Patch Editor renders: this exposes the per-entry ADDRESS (for the
        peek) and the grouping ``result`` token, and keeps the file-derived
        ``linkage_symbol`` in its own field so the widget renders it in a
        dedicated markup-safe cell (C-17), never interpolated into ``text``.

    Args:
        result (str): The entry's result token — ``"pass"`` / ``"fail"`` /
            ``"uncheckable"`` — the grouping key for the CHECKS screen.
        address (Optional[int]): The entry's ``address_start``, carried for
            the CHECKS hex peek (LLR-084.5).
        text (str): The rendered row — author-domain address range +
            expected / actual hex + result token, with the file-derived
            ``reason`` appended only when present (uncheckable rows).
        css_class (str): The ``sev-*`` class for the result — ``sev-error``
            (fail) / ``sev-warning`` (uncheckable) / ``sev-ok`` (pass), via
            ``css_class_for_severity``.
        linkage_symbol (Optional[str]): The entry's matching MAC/A2L symbol
            name (file-derived), rendered in its OWN cell; ``None`` when the
            entry is standalone. Optional so the four core fields keep the
            LLR-084.2 positional contract.

    Returns:
        None: Dataclass container.

    Dependencies:
        Used by:
            - ChangeService.check_display_rows
            - tui.checks_view.GroupedChecksPanel.render_groups (via app.py)
    """

    result: str
    address: Optional[int]
    text: str
    css_class: str
    linkage_symbol: Optional[str] = None


class ChangeService:
    """
    Summary:
        Stateful orchestration of the consolidated Patch Editor — owns one
        v2 :class:`ChangeDocument` and sequences the ``changes``-package
        calls the screen needs (LLR-003.4): both-kind entry mutation, v2
        load / validate / apply / save, the LLR-002.7 save-back, and the
        E4-seamed run-checks surface.

    The service is the only object that touches the ``changes`` package on
    the Patch Editor path: the screen widget and ``app.py`` call these
    methods and render the results, holding no JSON / model logic themselves
    (constraint C-7). One service instance lives per app; its document is the
    single source of truth for the entries table and the declaration-fault
    rendering (LLR-002.8).

    Args:
        None: Construct with an empty ``kind="change"`` document
        (``utf-8`` / ``text`` defaults) and no check runner.

    Data Flow:
        - ``add_entry`` / ``edit_entry`` / ``remove_entry`` mutate the
          document's entry list (both kinds, keyed by address).
        - ``load`` replaces the document via ``read_change_document``;
          ``save`` writes it via ``write_change_document``.
        - ``validate`` refreshes the collision findings and stamps image
          containment; ``apply`` runs the E2 engine and records the summary;
          ``save_patched`` persists the patched image and stamps
          ``ChangeSummary.saved_path``.
        - ``run_checks`` delegates to the ``check_runner`` seam — the real
          E4 engine by default, injectable for tests.
        - ``rows`` / ``issue_lines`` / ``check_rows`` shape display data for
          the screen.

    Dependencies:
        Uses:
            - changes.read_change_document / write_change_document
            - changes.collision_issues / classify_containment
            - changes.apply_change_document / save_patched_image
            - css_class_for_severity (check-row colouring)
        Used by:
            - PatchEditorPanel and S19TuiApp (the Patch Editor screen)
    """

    def __init__(self) -> None:
        #: The owned v2 document backing the Patch Editor entries table.
        self.document: ChangeDocument = self._empty_document()
        #: The summary of the most recent apply run (``None`` before any
        #: apply); its ``saved_path`` is stamped by :meth:`save_patched`.
        self.last_summary: Optional[ChangeSummary] = None
        #: The check-engine seam (LLR-004.5): a callable
        #: ``(document, mem_map, ranges, mac_records, a2l_tags) -> result``
        #: returning the LLR-004.3 ``CheckRunResult`` shape — ``entries``
        #: records with ``address_start`` / ``address_end`` /
        #: ``expected_bytes`` / ``actual_bytes`` / ``result``, plus an
        #: ``aggregates`` mapping with ``passed`` / ``failed`` /
        #: ``uncheckable`` keys. Defaults to the real E4 engine
        #: (``changes.check.run_check_document``); kept injectable so tests
        #: can substitute a stub.
        self.check_runner: Callable[..., object] = run_check_document
        #: The result object of the most recent check run (``None`` before
        #: any run or when the seam is unfilled).
        self.last_check_result: Optional[object] = None
        #: The image-load generation this service currently believes is
        #: loaded (batch-48 LLR-077.2, the BL-4 arm). A monotonic token
        #: OWNED BY ``app.py`` and pushed here via :meth:`set_image_generation`
        #: on every image install; ``0`` means "no image has been loaded".
        #: Object identity (``id(mem_map)``) is deliberately NOT used — CPython
        #: reuses ``id()`` values after GC, so a freed map and a freshly-loaded
        #: one can collide into a false "same image" match, which is precisely
        #: the bug this token exists to prevent.
        self.image_generation: int = 0
        #: The two-part provenance stamp of :attr:`last_check_result` —
        #: ``(document_signature, image_generation)`` describing the INPUTS the
        #: run was executed over (LLR-077.2 ★). ``rows`` emits result glyphs
        #: only while BOTH parts still equal the live values; on any mismatch
        #: every glyph degrades to :data:`GLYPH_NO_RESULT`.
        #:
        #: Both parts are load-bearing, and neither alone suffices:
        #:
        #: - ``last_check_result`` survives ``add_entry`` / ``remove_entry`` /
        #:   ``load`` / ``load_text`` (it is reset ONLY by ``undo`` / ``redo``),
        #:   so a mutated document would otherwise be index-aligned onto a
        #:   stale result. A COUNT is insufficient — an in-place per-entry JSON
        #:   edit preserves the count — hence a CONTENT signature.
        #: - ``run_checks`` reads each entry's ``actual_bytes`` from the IMAGE,
        #:   and this service is constructed once at ``app.py`` init and never
        #:   rebuilt on file load. Without the generation arm: check image A
        #:   (all pass) → load image B → the document is untouched → a
        #:   document-only signature still MATCHES → the glyphs render,
        #:   describing image A. Reachable via the most routine action in the
        #:   app, with no error path.
        #:
        #: ``mac_records`` / ``a2l_tags`` are also ``check_runner`` inputs but
        #: drive ``CheckRunEntry.linkage``, NOT ``.result``; the glyph renders
        #: ``.result`` only, so they are deliberately NOT covered.
        self._last_check_stamp: Optional[Tuple[object, int]] = None
        #: The status message the most recent check run returned (the
        #: ``ChangeActionResult.message`` of :meth:`run_checks`), kept beside
        #: the provenance stamp so :meth:`check_status_line` can show it ONLY
        #: while that run is still current (Inc 6, R-CHK-PE.10). Empty before
        #: any run and whenever the run is no longer current.
        self._last_check_message: str = ""
        #: Isolated external check-run slot (B4-Inc 2, R-TB4.7): stores runs
        #: published from Check Editor so Patch Editor entry glyphs, Patch
        #: Checks tab rows/strip/status, Patch undo/redo, and Reports Hub stay
        #: 100% isolated from external verification runs.
        self._external_check_result: Optional[object] = None
        self._external_check_source: str = ""
        self._external_check_generation: Optional[int] = None
        self._active_checks_view_source: str = ""
        #: The change-set undo history (US-068a / LLR-068a.1): a bounded stack
        #: of DEEP-COPY :class:`ChangeDocument` snapshots, each captured
        #: immediately before a document-mutating operation. :meth:`undo` pops
        #: from here; :meth:`_push_history` bounds it at :data:`_HISTORY_MAX`.
        self._undo_stack: List[ChangeDocument] = []
        #: The change-set redo stack — documents popped by :meth:`undo`,
        #: replayable by :meth:`redo`; cleared by :meth:`_push_history` on any
        #: fresh mutation (a new edit invalidates the redo future).
        self._redo_stack: List[ChangeDocument] = []
        #: The batch-99 (HLR-157, LLR-157.1) editor-image journal: address ->
        #: SOURCE byte, recorded the first time an apply writes an address.
        #: Every :meth:`apply` / :meth:`save_patched` first restores these
        #: bytes IN PLACE in the image dict (aliases hold it — the app.py
        #: merge points reuse one dict), then clears the journal and records
        #: the new write's pre-write bytes — which, post-restore, ARE the
        #: source bytes. The journal binds to ONE image dict (see
        #: :attr:`_image_map`); it deliberately survives a change-document
        #: load/unload, because it describes the IMAGE, and dropping it would
        #: leave the previous document's bytes in the image (premise P-6).
        self._journal: Dict[int, int] = {}
        #: The image dict the journal currently describes — ``None`` until
        #: the first apply/save. A different dict object at the next
        #: apply/save means a new file was loaded (every load path funnels
        #: through one install point and the MAC merges keep the live dict,
        #: so dict identity IS image identity here); the journal resets then.
        #: The reference is strong, so a freed dict's ``id()`` can never be
        #: reused to alias it (the LLR-077.2 id-reuse lesson, applied here).
        self._image_map: Optional[Dict[int, int]] = None
        #: The addresses the most recent apply applied (or the most recent
        #: save re-derived), or ``None`` when no apply is current —
        #: :meth:`undo` / :meth:`redo` / :meth:`remove_entry` /
        #: :meth:`edit_entry` / :meth:`edit_entry_json` / :meth:`load` /
        #: :meth:`load_text` invalidate it, because the document they leave
        #: behind no longer necessarily matches the last apply. An
        #: ``add_entry`` does NOT invalidate it: the added entry is exactly
        #: what :meth:`save_patched` must name as "not applied before this
        #: save", and the entries the last apply wrote stay applied.
        self._applied_addresses: Optional[frozenset[int]] = None
        #: The save-back status carrier (HLR-157 statement 3, PDR-UX-C6):
        #: the addresses applied before the most recent
        #: :meth:`save_patched` (still-document entries of the pre-save
        #: apply) and the document entries never applied before it, both in
        #: document order. ``app.py`` composes the final status line from
        #: these after the verify result lands.
        self.last_save_applied: Tuple[int, ...] = ()
        self.last_save_not_applied: Tuple[int, ...] = ()
        #: The batch-100 saved-state record (LLR-167.5, B100-I18): the bytes
        #: of the journaled addresses as last loaded or written, and the
        #: image dict they describe. Written by :meth:`mark_saved` after a
        #: load, a successful save-back and a successful Save project; read
        #: by :meth:`differs_from_last_saved`. Never consulted by the emit
        #: decision (A-08).
        self._saved_bytes: Dict[int, int] = {}
        self._saved_map: Optional[Dict[int, int]] = None

    @staticmethod
    def _empty_document() -> ChangeDocument:
        """
        Summary:
            Build the empty default document a fresh service owns — a valid
            v2 ``change`` envelope with ``utf-8`` text values and no entries.

        Returns:
            ChangeDocument: The empty ``kind="change"`` document.

        Dependencies:
            Used by:
                - ChangeService.__init__
        """
        return ChangeDocument(
            format=FORMAT_ID,
            version=FORMAT_VERSION,
            kind="change",
            encoding="utf-8",
            value_mode="text",
        )

    @property
    def issues(self) -> list[ValidationIssue]:
        """
        Summary:
            The document's current declaration faults — read-time findings
            plus the latest collision recomputation (LLR-002.8 carrier).

        Returns:
            list[ValidationIssue]: ``self.document.issues`` — the single
            issue store; persistent until a clean re-validate or a re-load.
        """
        return self.document.issues

    def is_empty(self) -> bool:
        """
        Summary:
            Report whether the document has no entries — the entries table's
            empty-state condition.

        Returns:
            bool: ``True`` when the entry list is empty.

        Dependencies:
            Used by:
                - PatchEditorPanel.refresh_entries
        """
        return not self.document.entries

    # ------------------------------------------------------------------
    # Change-set history — bounded deep-copy undo/redo (US-068a, LLR-068a.1/.2)
    # ------------------------------------------------------------------

    def _push_history(self) -> None:
        """
        Summary:
            Capture a deep-copy snapshot of the current document onto the undo
            stack immediately before a mutation, evicting the oldest snapshot
            past :data:`_HISTORY_MAX` and clearing the redo stack (a fresh
            mutation invalidates any redo future) — LLR-068a.1.

        Data Flow:
            - ``copy.deepcopy(self.document)`` → append to ``_undo_stack``;
              trim the head past the bound; empty ``_redo_stack``.

        Dependencies:
            Uses:
                - copy.deepcopy
            Used by:
                - add_entry / edit_entry / remove_entry / load / load_text
        """
        self._undo_stack.append(copy.deepcopy(self.document))
        if len(self._undo_stack) > _HISTORY_MAX:
            del self._undo_stack[0]
        self._redo_stack.clear()

    def undo(self) -> ChangeDocument:
        """
        Summary:
            Restore the immediately-prior change-set (LLR-068a.2): replace the
            live document with the top undo snapshot, pushing the current
            document onto the redo stack. An empty undo stack is a no-op that
            returns the unchanged document.

        Returns:
            ChangeDocument: The now-current document (the restored prior
            change-set, or the unchanged document when the undo stack is empty).

        Data Flow:
            - Empty stack → return ``self.document`` unchanged.
            - Else → push the live document onto ``_redo_stack``, pop the top
              undo snapshot as the new live document, and reset
              ``last_summary`` / ``last_check_result`` (a restored change-set
              has no matching apply or check run, so a stale check result must
              not survive the history move).

        Dependencies:
            Used by:
                - app.py ``on_patch_editor_panel_undo_requested``
        """
        if not self._undo_stack:
            return self.document
        self._redo_stack.append(self.document)
        self.document = self._undo_stack.pop()
        self.last_summary = None
        self.last_check_result = None
        if self._active_checks_view_source == "patch":
            self._active_checks_view_source = ""
        # HLR-157: the restored change-set no longer necessarily matches the
        # last apply — the next save names every document entry against a
        # fresh applied set.
        self._applied_addresses = None
        return self.document

    def redo(self) -> ChangeDocument:
        """
        Summary:
            Re-apply the most-recently-undone change-set (LLR-068a.2): replace
            the live document with the top redo snapshot, pushing the current
            document onto the undo stack. An empty redo stack is a no-op that
            returns the unchanged document.

        Returns:
            ChangeDocument: The now-current document (the re-applied change-set,
            or the unchanged document when the redo stack is empty).

        Data Flow:
            - Empty stack → return ``self.document`` unchanged.
            - Else → push the live document onto ``_undo_stack``, pop the top
              redo snapshot as the new live document, and reset
              ``last_summary`` / ``last_check_result`` (a re-applied change-set
              has no matching apply or check run, so a stale check result must
              not survive the history move).

        Dependencies:
            Used by:
                - app.py ``on_patch_editor_panel_redo_requested``
        """
        if not self._redo_stack:
            return self.document
        self._undo_stack.append(self.document)
        self.document = self._redo_stack.pop()
        self.last_summary = None
        self.last_check_result = None
        if self._active_checks_view_source == "patch":
            self._active_checks_view_source = ""
        # HLR-157: the re-applied change-set gets a fresh applied set at the
        # next apply/save — until then no entry is "applied before the save".
        self._applied_addresses = None
        return self.document

    def history_depths(self) -> dict[str, int]:
        """
        Summary:
            Return how many history steps are available backward and forward
            from the live document, plus the history bound — the history
            strip's data source (LLR-081.1).

        Returns:
            dict[str, int]: Every key of :data:`HISTORY_DEPTH_KEYS` in
            canonical order — ``back`` (steps :meth:`undo` can take),
            ``forward`` (steps :meth:`redo` can take), and ``bound``
            (:data:`_HISTORY_MAX`). Never partial.

        Data Flow:
            - ``back`` is ``len(self._undo_stack)``; ``forward`` is
              ``len(self._redo_stack)``; ``bound`` is the module constant.

        Dependencies:
            Uses:
                - self._undo_stack ; self._redo_stack ; _HISTORY_MAX
            Used by:
                - app.py, threaded into
                  ``PatchEditorPanel.set_undo_redo_enabled`` at all THREE
                  call sites (LLR-081.3)
                - tests/test_tui_patch_history_strip.py

        Example:
            >>> service = ChangeService()
            >>> service.history_depths()
            {'back': 0, 'forward': 0, 'bound': 20}
        """
        # DERIVED, never stored. No history cursor exists and this method does
        # NOT introduce one: a cursor would be a second source of truth that
        # `undo`/`redo`/`_push_history` would each have to remember to move,
        # and the one that forgot would silently misreport where the analyst
        # is in their own edit history.
        #
        # Why these two lengths are the step counts EXACTLY — the derivation is
        # the same predicate the moves themselves use, not a parallel model:
        #
        #   * `undo` no-ops iff `not self._undo_stack` (:533) and otherwise pops
        #     exactly one snapshot (:536). So the number of undo steps
        #     available IS `len(self._undo_stack)`. `redo` is the mirror
        #     (:565/:568).
        #   * `_push_history` appends the PRE-mutation document (:504), so
        #     after N mutations the stack holds N snapshots and N steps back
        #     exist — there is no "current position" snapshot on either stack
        #     to discount. This is where an off-by-one would live if the stacks
        #     held the live document too; they do not (it is `self.document`).
        #   * `bound` is honoured without arithmetic here: `_push_history`
        #     evicts at `> _HISTORY_MAX` (:505-506), so `back` saturates at 20
        #     rather than growing. `undo`/`redo` only MOVE snapshots between
        #     the two stacks (:535-536 / :567-568), which conserves
        #     `back + forward` — so the total cannot exceed the bound either,
        #     and `redo`'s unbounded-looking `append` (:567) cannot breach it.
        return {
            "back": len(self._undo_stack),
            "forward": len(self._redo_stack),
            "bound": _HISTORY_MAX,
        }

    # ------------------------------------------------------------------
    # Entry mutation — both kinds (LLR-003.4)
    # ------------------------------------------------------------------

    def _build_entry(
        self, address: int, value_text: str, bytes_text: str
    ) -> ChangeEntry:
        """
        Summary:
            Construct one v2 entry from the screen's value / bytes input
            fields — a non-blank bytes field wins (a ``"bytes"`` entry), a
            non-blank value field otherwise (a ``"string"`` entry encoded
            with the document's declared encoding).

        Args:
            address (int): The parsed entry start address.
            value_text (str): The string-value input text.
            bytes_text (str): The hex-bytes input text.

        Returns:
            ChangeEntry: The constructed entry.

        Raises:
            ValueError: When both fields are blank, a byte token is
                unparseable, the byte run is empty / out of range, or the
                string value does not encode under the document encoding.

        Data Flow:
            - Bytes field non-blank → ``parse_new_bytes`` →
              ``ChangeEntry("bytes", ...)``.
            - Else value field non-blank → encode with
              ``document.encoding`` → ``ChangeEntry("string", ...)``.

        Dependencies:
            Uses:
                - parse_new_bytes
            Used by:
                - add_entry / edit_entry
        """
        if bytes_text.strip():
            return ChangeEntry(
                ENTRY_KIND_BYTES, address, tuple(parse_new_bytes(bytes_text))
            )
        if value_text:
            try:
                encoded = value_text.encode(self.document.encoding)
            except (UnicodeEncodeError, LookupError) as exc:
                raise ValueError(
                    f"string value does not encode under "
                    f"{self.document.encoding!r}: {exc}"
                ) from None
            return ChangeEntry(
                ENTRY_KIND_STRING, address, tuple(encoded), value=value_text
            )
        raise ValueError("enter a string value or a run of new bytes")

    def _entry_index(self, address: int) -> int:
        """
        Summary:
            Find the index of the entry declared at ``address``.

        Args:
            address (int): The entry start address to look up.

        Returns:
            int: The index of the first entry with that address.

        Raises:
            KeyError: When no entry declares that address.

        Dependencies:
            Used by:
                - add_entry / edit_entry / remove_entry
        """
        for index, entry in enumerate(self.document.entries):
            if entry.address == address:
                return index
        raise KeyError(f"no change entry at address 0x{address:X}")

    def add_entry(
        self, address_text: str, value_text: str, bytes_text: str
    ) -> ChangeEntry:
        """
        Summary:
            Append one entry of either kind from the screen's address /
            value / bytes input fields (LLR-003.4 add, both kinds).

        Args:
            address_text (str): The address field (``parse_address``
                grammar).
            value_text (str): The string-value field — used when the bytes
                field is blank.
            bytes_text (str): The hex-bytes field — non-blank wins and makes
                a ``"bytes"`` entry.

        Returns:
            ChangeEntry: The appended entry.

        Raises:
            ValueError: When the address or content fields are invalid, or
                an entry already declares that address (use Edit).

        Data Flow:
            - Parse the address; refuse a duplicate address (the v2 file
              format keeps duplicates as collisions, but the interactive add
              treats one as an operator mistake); build and append.

        Dependencies:
            Uses:
                - parse_address / _build_entry / _entry_index
            Used by:
                - app.py ``add_entry`` action routing
        """
        address = parse_address(address_text)
        try:
            self._entry_index(address)
        except KeyError:
            entry = self._build_entry(address, value_text, bytes_text)
            # US-068a / LLR-068a.1: snapshot the pre-mutation document (after
            # validation, so a rejected input pushes no no-op snapshot).
            self._push_history()
            self.document.entries.append(entry)
            return entry
        raise ValueError(
            f"an entry at address 0x{address:X} already exists - use Edit"
        )

    def add_symbol_entry(
        self,
        symbol_text: str,
        value_text: str,
        a2l_data: Optional[dict],
    ) -> ChangeActionResult:
        """
        Summary:
            Append one change-5 symbol-referenced entry (batch-95 LLR-141.2)
            — the Patch Editor picker's backend entry point: resolve the
            symbol through the loaded A2L's tag map, interpret the value in
            physical units via the physical→raw encode, and append the
            bytes-form entry carrying the canonical tag name. An unknown
            symbol or an unencodable value REFUSES the add — the status
            message names the symbol — and 0 entries land.

        Args:
            symbol_text (str): The operator-typed / picked A2L tag name.
            value_text (str): The value in physical units.
            a2l_data (Optional[dict]): The loaded A2L payload (tag map +
                COMPU_METHOD side tables); ``None`` refuses named.

        Returns:
            ChangeActionResult: ``ok`` is ``True`` only when the entry was
                appended; ``issues`` carries the refusal (one ERROR) or the
                out-of-limits WARNING flags; ``message`` names the symbol on
                both paths.

        Raises:
            ValueError: When the resolved address is already taken (the
                interactive-add duplicate rule, same as :meth:`add_entry`).

        Data Flow:
            - Delegate to :func:`resolve_symbol_entry` (the pure backend).
            - On refusal: return the issues, append nothing.
            - On success: refuse a duplicate address, then snapshot +
              append (the LLR-068a.1 history discipline of :meth:`add_entry`).

        Dependencies:
            Uses:
                - resolve_symbol_entry / _entry_index / _push_history
            Used by:
                - the Patch Editor entry form (the change-5 UI surface)
        """
        resolved = resolve_symbol_entry(
            symbol_text, value_text, a2l_data,
            value_mode=self.document.value_mode,
        )
        if not resolved.ok or resolved.entry is None:
            message = (
                resolved.issues[0].message
                if resolved.issues
                else f"the symbol {symbol_text.strip()!r} was refused"
            )
            return ChangeActionResult(
                message=message, issues=resolved.issues, ok=False
            )
        entry = resolved.entry
        try:
            self._entry_index(entry.address)
        except KeyError:
            pass
        else:
            raise ValueError(
                f"an entry at address 0x{entry.address:X} already exists - "
                "use Edit"
            )
        self._push_history()
        self.document.entries.append(entry)
        return ChangeActionResult(
            message=(
                f"Added symbol {entry.symbol!r} -> 0x{entry.address:X} "
                f"({len(entry.encoded_bytes)} bytes)"
            ),
            issues=resolved.issues,
            ok=True,
        )

    def stage_definition(
        self,
        definition: Definition,
        a2l_data: dict,
        text: str,
        image: Optional[Mapping[int, int]],
    ) -> ChangeActionResult:
        """
        Summary:
            Stage one formula-bar edit (Inc 8, R-PE-DEF.50 / .51 / .56 / .57 /
            .59): encode ``text`` over the staged overlay (``image`` = the
            SOURCE view plus every entry of the document) through I-2's
            ``encode_definition`` — never the pre-I-2 physical encode — and
            hand the span to :meth:`_stage_encoded`.

        Args:
            definition (Definition): The row's fresh definition.
            a2l_data (dict): The A2L payload the definition came from.
            text (str): The operator's formula text.
            image (Optional[Mapping[int, int]]): The source view of the
                loaded image; ``None`` without an image.

        Returns:
            ChangeActionResult: ``ok`` False with ``Patch Editor: <refusal>``
                and no write on a refusal; else the stage result, with each
                encode notice in ``notices``.

        Dependencies:
            Uses:
                - StagedOverlay / encode_definition / decode_definition /
                  _stage_encoded
            Used by:
                - PatchMixin.on_staging_sheet_stage_requested
        """
        entries = [
            (entry.address, entry.encoded_bytes)
            for entry in self.document.entries
        ]
        encoded = encode_definition(
            definition, a2l_data, text, StagedOverlay(image, entries)
        )
        if isinstance(encoded, Refusal):
            return ChangeActionResult(
                message=f"Patch Editor: {encoded.message}", issues=[], ok=False
            )
        staged = StagedOverlay(image, entries + [(encoded.address, encoded.data)])
        decoded = decode_definition(definition, a2l_data, staged)
        shown = text if isinstance(decoded, Refusal) else decoded.text
        result = self._stage_encoded(definition.name, encoded, shown)
        if result.ok:
            result.notices = tuple(
                f"Patch Editor: {notice}" for notice in encoded.notices
            )
        return result

    def stage_record(
        self, name: str, encoded: Encoded, count: int
    ) -> ChangeActionResult:
        """
        Summary:
            Stage one encoded bench record (Inc 9): hand the span and a
            ``count``-worded display text to :meth:`_stage_encoded`, then fold
            any encode notices into a single status line.

        Args:
            name (str): The row's name.
            encoded (Encoded): The whole span to write.
            count (int): The number of values the record holds — words the
                ``shown`` text as ``1 value`` / ``N values``.

        Returns:
            ChangeActionResult: The stage result; on success with notices,
                ``notices`` holds one line naming the first notice and any
                remainder.

        Dependencies:
            Uses:
                - _stage_encoded
            Used by:
                - PatchMixin._stage_bench_record
        """
        word = "value" if count == 1 else "values"
        result = self._stage_encoded(name, encoded, f"{count} {word}")
        if result.ok and encoded.notices:
            first = encoded.notices[0]
            extra = len(encoded.notices) - 1
            text = f"Patch Editor: {first}" + (f" (+{extra} more)" if extra else "")
            result.notices = (text,)
        return result

    def _stage_encoded(
        self, name: str, encoded: Encoded, shown: str
    ) -> ChangeActionResult:
        """
        Summary:
            The stage seam (I-8.2, shared with Inc 9): write an encoded span
            into the document. An equal span replaces that entry with a bytes
            entry that keeps the old symbol; a span meeting no entry appends
            a bytes entry whose symbol is ``name``; a partial overlap is
            refused. It writes, refuses or reports only: no decode, no
            encode, no image.

        Args:
            name (str): The row's name (the symbol of an appended entry).
            encoded (Encoded): The whole span to write.
            shown (str): The caller's display text for the status message.

        Returns:
            ChangeActionResult: The status message; ``ok`` False on a
                partial overlap, with no history step.

        Dependencies:
            Uses:
                - _push_history / name_echo
            Used by:
                - ChangeService.stage_definition (Inc 9: stage_values)
        """
        start = encoded.address
        end = start + len(encoded.data)
        equal_index: Optional[int] = None
        for index, entry in enumerate(self.document.entries):
            low, high = entry.addressed_range
            if high <= start or low >= end:
                continue
            if (low, high) != (start, end):
                return ChangeActionResult(
                    message=(
                        f"Patch Editor: {name_echo(name)} overlaps the entry "
                        f"at 0x{entry.address:X} — remove that entry first."
                    ),
                    issues=[],
                    ok=False,
                )
            if equal_index is None:
                equal_index = index
        self._push_history()
        cleared_var: Optional[str] = None
        if equal_index is None:
            self.document.entries.append(
                ChangeEntry("bytes", start, tuple(encoded.data), symbol=name)
            )
        else:
            old = self.document.entries[equal_index]
            keep_funnel = (
                old.funnel_var is not None
                and old.funnel_mode == "hex"
                and not old.funnel_unresolved
                and (3 * len(encoded.data) - 1) <= FUNNEL_VALUE_MAX_LEN
            )
            if old.funnel_var is not None and not keep_funnel:
                cleared_var = old.funnel_var
            self.document.entries[equal_index] = ChangeEntry(
                "bytes",
                start,
                tuple(encoded.data),
                symbol=old.symbol,
                funnel_var=old.funnel_var if keep_funnel else None,
                funnel_mode="hex" if keep_funnel else None,
                funnel_unresolved=False,
            )
        self._refresh_funnel_issues(_ignore_missing_a2l=True)
        cleared_note = (
            f" Funnel binding ${{{cleared_var}}} cleared."
            if cleared_var is not None
            else ""
        )
        return ChangeActionResult(
            message=(
                f"Patch Editor: {name_echo(name)} staged as "
                f"{name_echo(shown)} ({len(encoded.data)} B at 0x{start:X})."
                f"{cleared_note}"
            ),
            issues=[],
            ok=True,
        )

    def edit_entry(
        self, address_text: str, value_text: str, bytes_text: str
    ) -> ChangeEntry:
        """
        Summary:
            Replace the entry declared at the typed address with a rebuilt
            entry of either kind (LLR-003.4 edit, both kinds).

        Args:
            address_text (str): The address field of the target entry.
            value_text (str): The new string-value field.
            bytes_text (str): The new hex-bytes field (non-blank wins).

        Returns:
            ChangeEntry: The replacement entry now held at that address.

        Raises:
            ValueError: When the address or content fields are invalid.
            KeyError: When no entry declares that address.

        Dependencies:
            Uses:
                - parse_address / _build_entry / _entry_index
            Used by:
                - app.py ``edit_entry`` action routing
        """
        address = parse_address(address_text)
        index = self._entry_index(address)
        old = self.document.entries[index]
        entry = self._build_entry(address, value_text, bytes_text)
        if (
            old.funnel_var is not None
            and old.funnel_mode == "hex"
            and not old.funnel_unresolved
            and entry.entry_type == ENTRY_KIND_BYTES
            and len(entry.encoded_bytes) == len(old.encoded_bytes)
            and (3 * len(entry.encoded_bytes) - 1) <= FUNNEL_VALUE_MAX_LEN
        ):
            entry = ChangeEntry(
                ENTRY_KIND_BYTES,
                entry.address,
                entry.encoded_bytes,
                value=None,
                status=entry.status,
                symbol=old.symbol,
                funnel_var=old.funnel_var,
                funnel_mode="hex",
                funnel_unresolved=False,
            )
        # US-068a / LLR-068a.1: snapshot the pre-mutation document (after the
        # index lookup + build, so a KeyError / invalid input pushes nothing).
        self._push_history()
        self.document.entries[index] = entry
        self._refresh_funnel_issues(_ignore_missing_a2l=True)
        # HLR-157: the edited entry's bytes were never applied — the next
        # save re-derives the image and names it as not applied before save.
        self._applied_addresses = None
        return entry

    def remove_entry(self, address_text: str) -> None:
        """
        Summary:
            Remove the entry declared at the typed address (LLR-003.4
            remove).

        Args:
            address_text (str): The address field of the target entry.

        Raises:
            ValueError: When the address field is blank / invalid.
            KeyError: When no entry declares that address.

        Dependencies:
            Uses:
                - parse_address / _entry_index
            Used by:
                - app.py ``remove_entry`` action routing
        """
        address = parse_address(address_text)
        index = self._entry_index(address)
        # US-068a / LLR-068a.1: snapshot the pre-mutation document (after the
        # index lookup, so a KeyError on an absent address pushes nothing).
        self._push_history()
        del self.document.entries[index]
        self._refresh_funnel_issues(_ignore_missing_a2l=True)
        # HLR-157: the removed entry must not linger as "applied before the
        # save" — the next save re-derives the image without it.
        self._applied_addresses = None

    def remove_entry_at(
        self,
        index: int,
        expected: Optional[Tuple[int, Tuple[int, ...]]] = None,
    ) -> ChangeEntry:
        """
        Summary:
            Remove only the entry at positional ``index`` after optional
            stale-row verification (R-PUX1-010, R-PUX1-011, R-PUX1-015).

        Args:
            index (int): Zero-based positional index into
                ``self.document.entries`` (non-bool ``int`` in range).
            expected (Optional[Tuple[int, Tuple[int, ...]]]): Optional
                ``(address, encoded_bytes)`` snapshot verified against
                ``entries[index]`` before mutating history.

        Returns:
            ChangeEntry: The removed entry.

        Raises:
            IndexError: When ``index`` is non-integer, boolean, negative, or
                outside ``range(len(self.document.entries))`` — before
                touching Undo history.
            ValueError: When ``expected`` is provided and does not match
                ``(entry.address, tuple(entry.encoded_bytes))`` — before
                touching Undo history.
        """
        if isinstance(index, bool) or not isinstance(index, int):
            raise IndexError(f"entry index must be an integer, got {index!r}")
        entries = self.document.entries
        if index < 0 or index >= len(entries):
            raise IndexError(
                f"entry index {index} out of range (0..{len(entries) - 1})"
                if entries
                else f"entry index {index} out of range (document is empty)"
            )
        entry = entries[index]
        if expected is not None:
            if (
                not isinstance(expected, tuple)
                or len(expected) != 2
                or isinstance(expected[0], bool)
                or not isinstance(expected[0], int)
            ):
                raise ValueError("expected snapshot must be (address, encoded_bytes)")
            exp_addr, exp_bytes = expected
            if not isinstance(
                exp_bytes, (bytes, bytearray, memoryview, list, tuple)
            ):
                raise ValueError(
                    "expected snapshot bytes must be a byte sequence"
                )
            expected_bytes = (
                () if entry.funnel_unresolved else tuple(entry.encoded_bytes)
            )
            if (entry.address, expected_bytes) != (
                exp_addr,
                tuple(exp_bytes),
            ):
                raise ValueError(
                    f"entry at index {index} changed before delete "
                    f"(expected 0x{exp_addr:X}, found 0x{entry.address:X})"
                )
        self._push_history()
        removed = self.document.entries.pop(index)
        self._refresh_funnel_issues(_ignore_missing_a2l=True)
        self._applied_addresses = None
        self.end_check_run()
        return removed

    def unstage_span(
        self,
        address: int,
        byte_length: int,
        symbol: Optional[str] = None,
    ) -> list[ChangeEntry]:
        """
        Summary:
            Remove every staged entry matching ``symbol`` overlapping
            ``[address, address + byte_length)`` or contained inside that
            interval without a conflicting symbol (R-PUX1-007, R-PUX1-011,
            R-PUX1-015).

        Args:
            address (int): Non-bool non-negative start address.
            byte_length (int): Non-bool strictly positive byte length (never
                coerced to 1).
            symbol (Optional[str]): Optional A2L symbol name matched
                case-insensitively after stripping whitespace.

        Returns:
            list[ChangeEntry]: Removed entries in original document order.

        Raises:
            KeyError: When ``address`` or ``byte_length`` is invalid or zero
                entries match — leaving document and Undo history unchanged.
        """
        if (
            isinstance(address, bool)
            or not isinstance(address, int)
            or address < 0
        ):
            raise KeyError(f"invalid unstage address {address!r}")
        if (
            isinstance(byte_length, bool)
            or not isinstance(byte_length, int)
            or byte_length <= 0
        ):
            raise KeyError(f"invalid unstage byte length {byte_length!r}")
        span_start = address
        span_end = address + byte_length
        norm_sym = (
            symbol.strip().lower()
            if isinstance(symbol, str) and symbol.strip()
            else None
        )
        matched_indices: list[int] = []
        for idx, entry in enumerate(self.document.entries):
            low, high = entry.addressed_range
            raw_esym = entry.symbol
            entry_sym = (
                raw_esym.strip().lower()
                if isinstance(raw_esym, str) and raw_esym.strip()
                else None
            )
            symbol_matches = norm_sym is not None and entry_sym == norm_sym
            overlaps = high > span_start and low < span_end
            contained = low >= span_start and high <= span_end
            no_conflict = entry_sym is None or symbol_matches
            if (symbol_matches and overlaps) or (contained and no_conflict):
                matched_indices.append(idx)
        if not matched_indices:
            raise KeyError(
                f"no staged entry covers 0x{span_start:X}..0x{span_end:X}"
            )
        self._push_history()
        matched_set = set(matched_indices)
        removed = [self.document.entries[i] for i in matched_indices]
        self.document.entries = [
            entry
            for i, entry in enumerate(self.document.entries)
            if i not in matched_set
        ]
        self._refresh_funnel_issues(_ignore_missing_a2l=True)
        self._applied_addresses = None
        self.end_check_run()
        return removed

    def entry_seed_json(self, index: int) -> str:
        """
        Summary:
            Serialize the entry at ``index`` to its canonical wire-form JSON
            as a SINGLE entry object (US-068b / LLR-068b.2) — the seed the
            per-entry JSON popup (``EntryJsonScreen``) opens with. Distinct
            from the whole-set popup seed (the full document): this returns
            just ``{"type", "address", "value"|"bytes"}`` for one entry, so
            the operator edits one entry in isolation.

        Args:
            index (int): The zero-based entry index — the selected row of
                ``#patch_doc_entries_table`` (document order).

        Returns:
            str: The one entry's canonical wire-form JSON, ``indent=2``.

        Raises:
            IndexError: When ``index`` is out of range (the caller
                bounds-checks against ``document.entries`` first).

        Data Flow:
            - Wrap the single entry in a one-entry :class:`ChangeDocument`
              carrying the live document's header, run it through the
              canonical :func:`serialize_change_document` writer, then extract
              the sole ``entries[0]`` object — so the seed uses the SAME wire
              form the per-entry parse route (:meth:`edit_entry_json`) accepts
              and no entry-encoding logic is duplicated here.

        Dependencies:
            Uses:
                - serialize_change_document
            Used by:
                - app.py ``on_patch_editor_panel_entry_edit_json_requested``
        """
        entry = self.document.entries[index]
        probe = ChangeDocument(
            format=self.document.format,
            version=self.document.version,
            kind=self.document.kind,
            encoding=self.document.encoding,
            value_mode=self.document.value_mode,
            entries=[entry],
        )
        payload = json.loads(serialize_change_document(probe))
        return json.dumps(payload["entries"][0], indent=2)

    def edit_entry_json(
        self, index: int, text: str, a2l_context: Optional[dict] = None
    ) -> ChangeActionResult:
        """
        Summary:
            Replace ONLY the entry at ``index`` with an entry parsed from the
            per-entry JSON popup's edited text (US-068b / LLR-068b.3), leaving
            every other entry byte-identical. The edited single-entry text is
            routed through the EXISTING validated document parser
            (:func:`parse_change_document`) by splicing it into a one-entry
            envelope built from the live document's header — the SAME
            collect-don't-abort seam :meth:`load_text` uses — so per-entry
            byte-validity / address-grammar rules and markup-safety apply and
            NO new parse/apply path is introduced. Malformed JSON, or an entry
            the parser rejects, leaves the document untouched and comes back as
            a non-``ok`` result carrying the collected findings (never an
            exception). A successful edit is a history-eligible mutation: it
            snapshots the prior document (LLR-068a.1) before the in-place
            replace.

        Args:
            index (int): The zero-based index of the entry to replace.
            text (str): The edited single-entry JSON from the popup — one wire
                entry object (``{"type", "address", "value"|"bytes"}``).
            a2l_context (Optional[dict]): The declared A2L context for
                change-5 symbol resolution; ``None`` refuses a symbol entry
                (the no-implicit-A2L law).

        Returns:
            ChangeActionResult: ``ok`` is ``True`` and ``message`` reports the
            edit when the text parsed to exactly one valid entry; otherwise
            ``ok`` is ``False``, the document is unchanged, and ``issues``
            carries every collected finding.

        Raises:
            KeyError: When ``index`` is out of range for the current document.

        Data Flow:
            - Bounds-check ``index``; build a one-entry envelope from the live
              header + the raw edited entry text; parse it through
              :func:`parse_change_document` (collect-don't-abort).
            - Reject (no mutation) when the parse produced an ERROR or did not
              yield exactly one entry; otherwise snapshot the document and
              replace ``entries[index]`` with the parsed entry.

        Dependencies:
            Uses:
                - parse_change_document / _push_history
            Used by:
                - app.py ``_apply_entry_json_edit`` (per-entry popup Confirm)
        """
        if index < 0 or index >= len(self.document.entries):
            raise KeyError(f"no change entry at index {index}")
        # Route the edited entry through the validated document parser by
        # splicing the raw text into a one-entry envelope built from the live
        # document's (already-canonical) header. Malformed text makes the whole
        # envelope invalid JSON, so parse_change_document reports MF-JSON-PARSE
        # — identical to the whole-set popup route; the untrusted text is
        # parsed, never eval'd.
        header = json.dumps(
            {
                "format": self.document.format,
                "version": self.document.version,
                "kind": self.document.kind,
                "encoding": self.document.encoding,
                "value_mode": self.document.value_mode,
            }
        )
        envelope_text = f'{header[:-1]}, "entries": [{text}]}}'
        probe = parse_change_document(
            envelope_text, a2l_context=a2l_context, preserve_funnel=True
        )
        if probe.has_errors or len(probe.entries) != 1:
            return ChangeActionResult(
                message="Patch Editor: entry edit rejected - see findings.",
                issues=list(probe.issues),
                ok=False,
            )
        new_entry = probe.entries[0]
        if new_entry.funnel_var is not None:
            other_vars = {
                e.funnel_var: e.address
                for i, e in enumerate(self.document.entries)
                if i != index and e.funnel_var is not None
            }
            if new_entry.funnel_var in other_vars:
                dup_issue = ValidationIssue(
                    code=CHG_FUNNEL_DUPLICATE,
                    severity=ValidationSeverity.ERROR,
                    message=(
                        f"Funnel variable {new_entry.funnel_var!r} is already "
                        f"bound at address 0x{other_vars[new_entry.funnel_var]:X}"
                    ),
                    artifact="changes",
                    address=new_entry.address,
                )
                return ChangeActionResult(
                    message=(
                        "Patch Editor: entry edit rejected - duplicate Funnel "
                        "variable."
                    ),
                    issues=[dup_issue],
                    ok=False,
                )
            if len(other_vars) + 1 > FUNNEL_MAX_ENTRIES:
                quota_issue = ValidationIssue(
                    code=CHG_FUNNEL_QUOTA,
                    severity=ValidationSeverity.ERROR,
                    message=(
                        f"Document would bind {len(other_vars) + 1} Funnel "
                        f"variables, over the {FUNNEL_MAX_ENTRIES}-variable "
                        f"Flow limit"
                    ),
                    artifact="changes",
                    address=new_entry.address,
                )
                return ChangeActionResult(
                    message=(
                        "Patch Editor: entry edit rejected - Funnel variable "
                        "quota exceeded."
                    ),
                    issues=[quota_issue],
                    ok=False,
                )
        self._push_history()
        self.document.entries[index] = new_entry
        self._refresh_funnel_issues(a2l_context=a2l_context)
        # HLR-157: same invalidation as edit_entry — the replaced entry's
        # bytes were never applied.
        self._applied_addresses = None
        return ChangeActionResult(
            message=f"Patch Editor: entry {index} updated.",
            issues=[],
            ok=True,
        )

    # ------------------------------------------------------------------
    # Funnel variable contract & binding orchestration (US-PUX4)
    # ------------------------------------------------------------------

    def suggest_funnel_var_name(self, index: int) -> str:
        """Deterministically suggest a sanitized ``[A-Z0-9_]{1,32}`` Funnel var name (R-PUX4-005)."""
        if (
            isinstance(index, bool)
            or not isinstance(index, int)
            or not (0 <= index < len(self.document.entries))
        ):
            raise IndexError(f"entry index {index!r} out of range")
        entry = self.document.entries[index]
        base = ""
        if isinstance(entry.symbol, str) and entry.symbol.strip():
            sanitized = _sanitize_raw_token(entry.symbol, limit=128)
            base = re.sub(r"[^A-Z0-9]+", "_", sanitized.upper()).strip("_")
        if not base:
            base = f"PATCH_{entry.address:X}"
        base = base[:32].rstrip("_") or f"PATCH_{entry.address:X}"[:32]
        other_vars = {
            e.funnel_var
            for i, e in enumerate(self.document.entries)
            if i != index and e.funnel_var
        }
        if base not in other_vars:
            return base
        counter = 2
        while True:
            suffix = f"_{counter}"
            max_base = 32 - len(suffix)
            clipped = base[:max_base].rstrip("_") or "V"
            candidate = f"{clipped}{suffix}"
            if candidate not in other_vars:
                return candidate
            counter += 1

    def funnel_defaults(self) -> Tuple[Tuple[str, str], ...]:
        """Return document-order ``(funnel_var, canonical_default)`` pairs for resolved bindings."""
        pairs: List[Tuple[str, str]] = []
        for entry in self.document.entries:
            if entry.funnel_var is None or entry.funnel_unresolved:
                continue
            val = entry.funnel_default_value()
            if val is not None:
                pairs.append((entry.funnel_var, val))
        return tuple(pairs)

    def missing_funnel_defaults(self) -> Tuple[str, ...]:
        """Return variable names of entries with unresolved bare placeholders."""
        return tuple(
            entry.funnel_var
            for entry in self.document.entries
            if entry.funnel_var is not None and entry.funnel_unresolved
        )

    def evaluate_funnel_contract(
        self,
        index: int,
        var_name: str,
        mode: str,
        a2l_context: Optional[dict] = None,
        *,
        request_seq: int = 0,
    ) -> FunnelContractPreview:
        """Pure O(1) single-entry 4-guard Funnel contract evaluator (R-PUX4-005/.006/.012)."""
        current_defaults = self.funnel_defaults()
        raw_var = var_name if isinstance(var_name, str) else ""
        norm_mode = mode if isinstance(mode, str) else "hex"
        if (
            isinstance(index, bool)
            or not isinstance(index, int)
            or not (0 <= index < len(self.document.entries))
        ):
            return FunnelContractPreview(
                ok=False,
                request_seq=request_seq,
                index=-1,
                var_name=_sanitize_raw_token(raw_var, 32),
                mode=norm_mode,
                default_value=None,
                emit_preview_line="",
                default_preview_line="",
                symbol_caution="",
                all_defaults=current_defaults,
                name_ok=False,
                name_reason="No entry selected",
                unique_ok=False,
                unique_reason="No entry selected",
                quota_ok=False,
                quota_reason="No entry selected",
                quota_used=len(current_defaults),
                quota_limit=FUNNEL_MAX_ENTRIES,
                roundtrip_ok=False,
                roundtrip_reason="Entry index out of range",
                error="No staged entry selected",
            )

        entry = self.document.entries[index]
        other_vars = {
            e.funnel_var
            for i, e in enumerate(self.document.entries)
            if i != index and e.funnel_var
        }

        # Guard 1: Name grammar (strict fullmatch blocks trailing newline).
        if not raw_var:
            name_ok = False
            name_reason = "Enter variable name [A-Z0-9_]{1,32}"
        elif FUNNEL_NAME_RE.fullmatch(raw_var) is None:
            name_ok = False
            name_reason = "Name must match [A-Z0-9_]{1,32} (uppercase/digits/_)"
        else:
            name_ok = True
            name_reason = "OK"

        # Guard 2: Cross-entry uniqueness (excluding self).
        if not raw_var:
            unique_ok = False
            unique_reason = "Enter variable name"
        elif raw_var in other_vars:
            unique_ok = False
            unique_reason = (
                f"${{{_sanitize_raw_token(raw_var, 32)}}} already bound on another entry"
            )
        else:
            unique_ok = True
            unique_reason = "Unique in document"

        # Guard 3: 32-variable quota (self-rebind never double-counted).
        quota_used = len(other_vars) + 1
        quota_ok = quota_used <= FUNNEL_MAX_ENTRIES
        quota_reason = (
            f"{quota_used}/{FUNNEL_MAX_ENTRIES}"
            if quota_ok
            else f"Quota exceeded ({quota_used}/{FUNNEL_MAX_ENTRIES})"
        )

        display_var = (
            raw_var if name_ok else (_sanitize_raw_token(raw_var, 32) or "VAR")
        )

        # Refuse fail-closed on unresolved bare placeholder (F-3).
        if entry.funnel_unresolved:
            reason = (
                "Unresolved placeholder — edit concrete bytes before binding"
            )
            emit_line = json.dumps(
                _encode_entry(entry), separators=(",", ":"), ensure_ascii=True
            )
            return FunnelContractPreview(
                ok=False,
                request_seq=request_seq,
                index=index,
                var_name=raw_var,
                mode=norm_mode,
                default_value=None,
                emit_preview_line=emit_line,
                default_preview_line=f"${{{display_var}}} = (no default)",
                symbol_caution="",
                all_defaults=current_defaults,
                name_ok=name_ok,
                name_reason=name_reason,
                unique_ok=unique_ok,
                unique_reason=unique_reason,
                quota_ok=quota_ok,
                quota_reason=quota_reason,
                quota_used=quota_used,
                quota_limit=FUNNEL_MAX_ENTRIES,
                roundtrip_ok=False,
                roundtrip_reason=reason,
                error=reason,
            )

        if norm_mode not in FUNNEL_MODES:
            reason = f"Unsupported emit mode: {_sanitize_raw_token(norm_mode, 16)}"
            return FunnelContractPreview(
                ok=False,
                request_seq=request_seq,
                index=index,
                var_name=raw_var,
                mode=norm_mode,
                default_value=None,
                emit_preview_line="",
                default_preview_line="",
                symbol_caution="",
                all_defaults=current_defaults,
                name_ok=name_ok,
                name_reason=name_reason,
                unique_ok=unique_ok,
                unique_reason=unique_reason,
                quota_ok=quota_ok,
                quota_reason=quota_reason,
                quota_used=quota_used,
                quota_limit=FUNNEL_MAX_ENTRIES,
                roundtrip_ok=False,
                roundtrip_reason=reason,
                error=reason,
            )

        # Guard 4: Default derivation + single-entry strict round-trip probe.
        roundtrip_ok = True
        roundtrip_reason = "Round-trip verified"
        default_value: Optional[str] = None
        symbol_caution = ""
        candidate_text: Optional[str] = None

        if norm_mode == "hex":
            hex_default = " ".join(f"{b:02X}" for b in entry.encoded_bytes)
            if len(hex_default) > FUNNEL_VALUE_MAX_LEN:
                roundtrip_ok = False
                roundtrip_reason = (
                    f"Hex default ({len(entry.encoded_bytes)} B / "
                    f"{len(hex_default)} chars) exceeds "
                    f"{FUNNEL_VALUE_MAX_LEN}-char (85 B) Flow limit"
                )
            else:
                default_value = hex_default
        else:
            if entry.symbol is not None:
                symbol_caution = (
                    f"Note: text mode omits A2L symbol "
                    f"{_sanitize_raw_token(entry.symbol, 48)} on wire"
                )
            if self.document.value_mode != "text":
                roundtrip_ok = False
                roundtrip_reason = (
                    "Text mode requires value_mode='text' (not 'codes')"
                )
            else:
                if (
                    entry.entry_type == ENTRY_KIND_STRING
                    and isinstance(entry.value, str)
                ):
                    candidate_text = entry.value
                else:
                    try:
                        candidate_text = bytes(entry.encoded_bytes).decode(
                            "utf-8"
                        )
                    except UnicodeDecodeError:
                        candidate_text = None
                        roundtrip_ok = False
                        roundtrip_reason = (
                            "Bytes are not valid UTF-8 for text mode"
                        )
                if candidate_text is not None:
                    try:
                        reencoded = candidate_text.encode(
                            self.document.encoding
                        )
                    except (UnicodeEncodeError, LookupError) as exc:
                        reencoded = None
                        roundtrip_ok = False
                        roundtrip_reason = (
                            f"Text cannot encode under "
                            f"{self.document.encoding!r}: {type(exc).__name__}"
                        )
                    if (
                        reencoded is not None
                        and tuple(reencoded) != entry.encoded_bytes
                    ):
                        roundtrip_ok = False
                        roundtrip_reason = (
                            f"Text re-encoding under {self.document.encoding!r} "
                            "does not match staged bytes"
                        )
                    if roundtrip_ok:
                        val_err = validate_funnel_value(candidate_text)
                        if val_err is not None:
                            roundtrip_ok = False
                            roundtrip_reason = val_err
                        else:
                            default_value = candidate_text

        if roundtrip_ok and default_value is not None:
            probe_var = raw_var if name_ok else "PROBE_VAR"
            try:
                if norm_mode == "hex":
                    candidate_entry = ChangeEntry(
                        entry_type=ENTRY_KIND_BYTES,
                        address=entry.address,
                        encoded_bytes=entry.encoded_bytes,
                        value=None,
                        symbol=entry.symbol,
                        funnel_var=probe_var,
                        funnel_mode="hex",
                        funnel_unresolved=False,
                    )
                else:
                    candidate_entry = ChangeEntry(
                        entry_type=ENTRY_KIND_STRING,
                        address=entry.address,
                        encoded_bytes=entry.encoded_bytes,
                        value=default_value,
                        symbol=None,
                        funnel_var=probe_var,
                        funnel_mode="text",
                        funnel_unresolved=False,
                    )
                probe_doc = ChangeDocument(
                    format=self.document.format,
                    version=self.document.version,
                    kind=self.document.kind,
                    encoding=self.document.encoding,
                    value_mode=self.document.value_mode,
                    entries=[candidate_entry],
                )
                serialized = serialize_change_document(probe_doc).decode(
                    "ascii"
                )
                substituted, missing = substitute_funnel(
                    serialized, [(probe_var, default_value)]
                )
                if missing:
                    roundtrip_ok = False
                    roundtrip_reason = (
                        f"Unsubstituted placeholder(s): {', '.join(missing)}"
                    )
                else:
                    parsed = parse_change_document(
                        substituted,
                        a2l_context=a2l_context,
                        preserve_funnel=False,
                    )
                    if parsed.has_errors:
                        first_err = next(
                            (
                                i
                                for i in parsed.issues
                                if i.severity is ValidationSeverity.ERROR
                            ),
                            parsed.issues[0],
                        )
                        roundtrip_ok = False
                        msg_clean = first_err.message
                        if entry.symbol is not None:
                            msg_clean = msg_clean.replace(
                                repr(entry.symbol),
                                repr(_sanitize_raw_token(entry.symbol, 48)),
                            )
                        roundtrip_reason = _sanitize_raw_token(
                            f"[{first_err.code}] {msg_clean}", 120
                        )
                    elif (
                        len(parsed.entries) != 1
                        or parsed.entries[0].encoded_bytes
                        != entry.encoded_bytes
                        or parsed.entries[0].address != entry.address
                    ):
                        roundtrip_ok = False
                        roundtrip_reason = (
                            "Strict round-trip parse did not match staged bytes"
                        )
                    elif a2l_context and norm_mode == "hex":
                        a2l_issues = validate_patch_document_against_a2l(
                            parsed, a2l_context, strict_limits=True
                        )
                        a2l_err = next(
                            (
                                i
                                for i in a2l_issues
                                if i.severity is ValidationSeverity.ERROR
                            ),
                            None,
                        )
                        if a2l_err is not None:
                            roundtrip_ok = False
                            a2l_msg = a2l_err.message
                            if entry.symbol is not None:
                                a2l_msg = a2l_msg.replace(
                                    repr(entry.symbol),
                                    repr(_sanitize_raw_token(entry.symbol, 48)),
                                )
                            roundtrip_reason = _sanitize_raw_token(
                                f"[{a2l_err.code}] {a2l_msg}", 120
                            )
            except (ValueError, UnicodeError) as exc:
                roundtrip_ok = False
                roundtrip_reason = _sanitize_raw_token(str(exc), 120)

        if norm_mode == "hex":
            wire_preview: dict[str, object] = {
                "type": "bytes",
                "address": f"0x{entry.address:X}",
                "bytes": f"${{{display_var}}}",
            }
            if entry.symbol is not None:
                wire_preview["symbol"] = entry.symbol
        else:
            wire_preview = {
                "type": "string",
                "address": f"0x{entry.address:X}",
                "value": f"${{{display_var}}}",
            }
        emit_preview_line = json.dumps(
            wire_preview, separators=(",", ":"), ensure_ascii=True
        )
        default_preview_line = (
            f"${{{display_var}}} = {default_value}"
            if default_value is not None
            else f"${{{display_var}}} = (unavailable)"
        )

        ok = bool(name_ok and unique_ok and quota_ok and roundtrip_ok)
        error: Optional[str] = None
        if not ok:
            for passed, reason in (
                (name_ok, name_reason),
                (unique_ok, unique_reason),
                (quota_ok, quota_reason),
                (roundtrip_ok, roundtrip_reason),
            ):
                if not passed:
                    error = reason
                    break

        return FunnelContractPreview(
            ok=ok,
            request_seq=request_seq,
            index=index,
            var_name=raw_var,
            mode=norm_mode,
            default_value=default_value,
            emit_preview_line=emit_preview_line,
            default_preview_line=default_preview_line,
            symbol_caution=symbol_caution,
            all_defaults=current_defaults,
            name_ok=name_ok,
            name_reason=name_reason,
            unique_ok=unique_ok,
            unique_reason=unique_reason,
            quota_ok=quota_ok,
            quota_reason=quota_reason,
            quota_used=quota_used,
            quota_limit=FUNNEL_MAX_ENTRIES,
            roundtrip_ok=roundtrip_ok,
            roundtrip_reason=roundtrip_reason,
            error=error,
        )

    def bind_funnel_var(
        self,
        index: int,
        var_name: str,
        mode: str,
        a2l_context: Optional[dict] = None,
        *,
        expected: Optional[Tuple[int, str]] = None,
    ) -> ChangeActionResult:
        """Commit a validated Funnel binding on ``entries[index]`` with Undo snapshot (R-PUX4-007)."""
        if (
            isinstance(index, bool)
            or not isinstance(index, int)
            or not (0 <= index < len(self.document.entries))
        ):
            return ChangeActionResult(
                message="Funnel bind refused: entry index out of range.",
                issues=[],
                ok=False,
            )
        entry = self.document.entries[index]
        if expected is not None:
            if (
                not isinstance(expected, tuple)
                or len(expected) != 2
                or (entry.address, entry.entry_type) != expected
            ):
                return ChangeActionResult(
                    message=(
                        "Funnel bind refused: selected entry changed before "
                        "commit."
                    ),
                    issues=[],
                    ok=False,
                )
        preview = self.evaluate_funnel_contract(
            index, var_name, mode, a2l_context=a2l_context
        )
        if not preview.ok or preview.default_value is None:
            return ChangeActionResult(
                message=(
                    f"Funnel bind refused: "
                    f"{preview.error or 'contract check failed'}"
                ),
                issues=[],
                ok=False,
            )
        if mode == "hex":
            bound = ChangeEntry(
                entry_type=ENTRY_KIND_BYTES,
                address=entry.address,
                encoded_bytes=entry.encoded_bytes,
                value=None,
                status=entry.status,
                symbol=entry.symbol,
                funnel_var=preview.var_name,
                funnel_mode="hex",
                funnel_unresolved=False,
            )
        else:
            bound = ChangeEntry(
                entry_type=ENTRY_KIND_STRING,
                address=entry.address,
                encoded_bytes=entry.encoded_bytes,
                value=preview.default_value,
                status=entry.status,
                symbol=None,
                funnel_var=preview.var_name,
                funnel_mode="text",
                funnel_unresolved=False,
            )
        self._push_history()
        self.document.entries[index] = bound
        self._refresh_funnel_issues(a2l_context=a2l_context)
        self._applied_addresses = None
        self.end_check_run()
        symbol_note = (
            f" (A2L symbol {_sanitize_raw_token(entry.symbol, 48)} omitted on text wire)"
            if mode == "text" and entry.symbol is not None
            else ""
        )
        return ChangeActionResult(
            message=(
                f"Funnel bound ${{{bound.funnel_var}}} ({bound.funnel_mode}) "
                f"at 0x{bound.address:X}{symbol_note}."
            ),
            issues=list(self.document.issues),
            ok=True,
        )

    def unbind_funnel_var(
        self,
        index: int,
        *,
        expected: Optional[Tuple[int, str]] = None,
    ) -> ChangeActionResult:
        """Clear a resolved Funnel binding back to concrete bytes/value with Undo snapshot (R-PUX4-007)."""
        if (
            isinstance(index, bool)
            or not isinstance(index, int)
            or not (0 <= index < len(self.document.entries))
        ):
            return ChangeActionResult(
                message="Funnel clear refused: entry index out of range.",
                issues=[],
                ok=False,
            )
        entry = self.document.entries[index]
        if expected is not None:
            if (
                not isinstance(expected, tuple)
                or len(expected) != 2
                or (entry.address, entry.entry_type) != expected
            ):
                return ChangeActionResult(
                    message=(
                        "Funnel clear refused: selected entry changed before "
                        "commit."
                    ),
                    issues=[],
                    ok=False,
                )
        if entry.funnel_var is None:
            return ChangeActionResult(
                message=(
                    "Funnel clear refused: entry has no Funnel variable "
                    "binding."
                ),
                issues=[],
                ok=False,
            )
        if entry.funnel_unresolved:
            return ChangeActionResult(
                message=(
                    f"Funnel clear refused: ${{{entry.funnel_var}}} has no "
                    "concrete default bytes — edit concrete bytes or remove "
                    "the entry instead."
                ),
                issues=[],
                ok=False,
            )
        old_var = entry.funnel_var
        unbound = ChangeEntry(
            entry_type=entry.entry_type,
            address=entry.address,
            encoded_bytes=entry.encoded_bytes,
            value=entry.value,
            status=entry.status,
            symbol=entry.symbol,
            funnel_var=None,
            funnel_mode=None,
            funnel_unresolved=False,
        )
        self._push_history()
        self.document.entries[index] = unbound
        self._refresh_funnel_issues(_ignore_missing_a2l=True)
        self._applied_addresses = None
        self.end_check_run()
        return ChangeActionResult(
            message=(
                f"Funnel binding ${{{old_var}}} cleared at "
                f"0x{unbound.address:X}."
            ),
            issues=list(self.document.issues),
            ok=True,
        )

    def validate_funnel_bindings(
        self,
        a2l_context: Optional[dict] = None,
        *,
        _ignore_missing_a2l: bool = False,
    ) -> list[ValidationIssue]:
        """Validate all Funnel bindings in ``self.document`` (R-PUX4-008, R-PUX4-012)."""
        findings: list[ValidationIssue] = []
        seen_vars: Dict[str, int] = {}
        bound_addresses: set[int] = set()
        structural_error = False

        for entry in self.document.entries:
            if entry.funnel_var is None:
                continue
            bound_addresses.add(entry.address)
            if entry.funnel_unresolved:
                structural_error = True
                findings.append(
                    ValidationIssue(
                        code=CHG_FUNNEL_DEFAULT_MISSING,
                        severity=ValidationSeverity.ERROR,
                        message=(
                            f"Funnel placeholder ${{{entry.funnel_var}}} at "
                            f"address 0x{entry.address:X} has no "
                            f"funnel_default — edit concrete bytes before "
                            f"binding or applying"
                        ),
                        artifact="changes",
                        address=entry.address,
                    )
                )
            else:
                default_val = entry.funnel_default_value()
                if (
                    FUNNEL_NAME_RE.fullmatch(entry.funnel_var) is None
                    or entry.funnel_mode not in FUNNEL_MODES
                    or default_val is None
                    or not is_safe_funnel_value(default_val)
                ):
                    structural_error = True
                    findings.append(
                        ValidationIssue(
                            code=CHG_FUNNEL_CONTRACT,
                            severity=ValidationSeverity.ERROR,
                            message=(
                                f"Funnel binding at address 0x{entry.address:X} "
                                "fails contract safety checks"
                            ),
                            artifact="changes",
                            address=entry.address,
                        )
                    )
            if entry.funnel_var in seen_vars:
                structural_error = True
                findings.append(
                    ValidationIssue(
                        code=CHG_FUNNEL_DUPLICATE,
                        severity=ValidationSeverity.ERROR,
                        message=(
                            f"Funnel variable {entry.funnel_var!r} is bound "
                            f"more than once (0x{seen_vars[entry.funnel_var]:X} "
                            f"and 0x{entry.address:X})"
                        ),
                        artifact="changes",
                        address=entry.address,
                    )
                )
            else:
                seen_vars[entry.funnel_var] = entry.address

        if len(seen_vars) > FUNNEL_MAX_ENTRIES:
            structural_error = True
            findings.append(
                ValidationIssue(
                    code=CHG_FUNNEL_QUOTA,
                    severity=ValidationSeverity.ERROR,
                    message=(
                        f"Document binds {len(seen_vars)} Funnel variables, "
                        f"over the {FUNNEL_MAX_ENTRIES}-variable Flow limit"
                    ),
                    artifact="changes",
                )
            )

        if seen_vars and not structural_error:
            # Probe each bound entry in isolation so unrelated unbound literal
            # string entries carrying "${OTHER}" never trip a false error (F-19/S-10).
            for entry in self.document.entries:
                if entry.funnel_var is None or entry.funnel_unresolved:
                    continue
                default_val = entry.funnel_default_value()
                if default_val is None:
                    continue
                try:
                    single_doc = ChangeDocument(
                        format=self.document.format,
                        version=self.document.version,
                        kind=self.document.kind,
                        encoding=self.document.encoding,
                        value_mode=self.document.value_mode,
                        entries=[entry],
                    )
                    serialized = serialize_change_document(single_doc).decode(
                        "ascii"
                    )
                    substituted, missing = substitute_funnel(
                        serialized, ((entry.funnel_var, default_val),)
                    )
                    if missing:
                        findings.append(
                            ValidationIssue(
                                code=CHG_FUNNEL_CONTRACT,
                                severity=ValidationSeverity.ERROR,
                                message=(
                                    f"Funnel round-trip left unsubstituted "
                                    f"placeholder(s): {', '.join(missing[:5])}"
                                ),
                                artifact="changes",
                                address=entry.address,
                            )
                        )
                        continue
                    parsed = parse_change_document(
                        substituted,
                        a2l_context=a2l_context,
                        preserve_funnel=False,
                    )
                    for issue in parsed.issues:
                        if issue.severity is not ValidationSeverity.ERROR:
                            continue
                        if issue.code == CHG_COLLISION:
                            continue
                        if (
                            _ignore_missing_a2l
                            and issue.code == CHG_SYMBOL_UNRESOLVED
                        ):
                            continue
                        findings.append(
                            ValidationIssue(
                                code=CHG_FUNNEL_CONTRACT,
                                severity=ValidationSeverity.ERROR,
                                message=(
                                    f"Funnel round-trip failed: "
                                    f"[{issue.code}] {issue.message}"
                                ),
                                artifact="changes",
                                address=issue.address or entry.address,
                            )
                        )
                except (ValueError, UnicodeError) as exc:
                    findings.append(
                        ValidationIssue(
                            code=CHG_FUNNEL_CONTRACT,
                            severity=ValidationSeverity.ERROR,
                            message=(
                                "Funnel round-trip failed: "
                                f"{_sanitize_raw_token(str(exc), 120)}"
                            ),
                            artifact="changes",
                            address=entry.address,
                        )
                    )
        return findings

    def _refresh_funnel_issues(
        self,
        a2l_context: Optional[dict] = None,
        *,
        _ignore_missing_a2l: bool = False,
        clear_stale_meta: bool = True,
    ) -> list[ValidationIssue]:
        """Strip stale recomputable ``CHG-FUNNEL-*`` issues and append fresh findings.

        When ``a2l_context is None`` and ``_ignore_missing_a2l=True`` (F-17),
        preserve previously recorded A2L symbol/drift ``CHG-FUNNEL-CONTRACT``
        findings for bound entries that still carry a symbol at the same
        address so ``rederive_for_save`` or unrelated mutations never silently
        erase an existing symbol fault. Load paths pass
        ``clear_stale_meta=False`` so load-time ``CHG-FUNNEL-STALE-META``
        warnings stay visible until an entry mutation clears them.
        """
        drop_codes = (
            _FUNNEL_RECOMPUTED_CODES | {CHG_FUNNEL_STALE_META}
            if clear_stale_meta
            else _FUNNEL_RECOMPUTED_CODES
        )
        retained = [
            issue
            for issue in self.document.issues
            if issue.code not in drop_codes
        ]
        prior_symbol_faults: list[ValidationIssue] = []
        if a2l_context is None and _ignore_missing_a2l:
            bound_symbol_addrs = {
                e.address
                for e in self.document.entries
                if e.funnel_var is not None and e.symbol is not None
            }
            for issue in self.document.issues:
                if (
                    issue.code == CHG_FUNNEL_CONTRACT
                    and issue.address in bound_symbol_addrs
                    and (
                        "[CHG-SYMBOL-UNRESOLVED]" in issue.message
                        or "[CHG-SYMBOL-VALUE]" in issue.message
                    )
                ):
                    prior_symbol_faults.append(issue)
        fresh = self.validate_funnel_bindings(
            a2l_context=a2l_context,
            _ignore_missing_a2l=_ignore_missing_a2l,
        )
        fresh_keys = {(i.code, i.address, i.message) for i in fresh}
        preserved = [
            i
            for i in prior_symbol_faults
            if (i.code, i.address, i.message) not in fresh_keys
        ]
        self.document.issues = retained + preserved + fresh
        return preserved + fresh

    # ------------------------------------------------------------------
    # Document lifecycle — load / validate / save (LLR-003.4)
    # ------------------------------------------------------------------

    def load(
        self,
        path_text: str,
        base_dir: Path,
        a2l_context: Optional[dict] = None,
    ) -> ChangeActionResult:
        """
        Summary:
            Read a v2 change/check JSON file into the owned document,
            replacing it (LLR-003.4 load). A legacy ``.cdfx`` or v1 JSON
            file comes back as an empty document carrying exactly one ERROR
            finding (``MF-JSON-PARSE`` / ``CHG-V1-FORMAT`` — LLR-003.5);
            the reader never raises.

        Args:
            path_text (str): The user-typed change-file path — resolved by
                ``read_change_document`` through
                ``workspace.resolve_input_path``.
            base_dir (Path): The directory a relative ``path_text`` resolves
                against — normally the app working directory.
            a2l_context (Optional[dict]): The declared A2L context for
                change-5 symbol resolution (batch-95 LLR-141) — forwarded to
                ``read_change_document``; ``None`` refuses every symbol
                entry named (no implicit A2L).

        Returns:
            ChangeActionResult: ``ok`` is ``True`` when the document parsed
            with no ERROR finding; ``message`` reports the kind / entry /
            error counts; ``issues`` carries every collected finding.

        Data Flow:
            - Delegate to ``read_change_document`` (collect-don't-abort);
              **replace** the owned document so the table and the
              declaration-fault rendering reflect the file (LLR-002.8: a
              re-load is how a corrected document clears prior faults).
            - Reset ``last_summary`` — a fresh document has no apply yet.

        Dependencies:
            Uses:
                - read_change_document
            Used by:
                - app.py ``load_doc`` action routing
        """
        document = read_change_document(
            path_text.strip(),
            base_dir,
            a2l_context=a2l_context,
            preserve_funnel=True,
        )
        # US-068a / LLR-068a.1: snapshot the outgoing document before the
        # replace, so an undo can restore the pre-load change-set.
        self._push_history()
        self.document = document
        if self.document.entries:
            self._refresh_funnel_issues(
                a2l_context=a2l_context, clear_stale_meta=False
            )
        self.last_summary = None
        # HLR-157: a fresh document has no apply — the journal stays (it
        # describes the IMAGE and the next apply/save still owes the old
        # document's addresses their restore), but the applied set resets.
        self._applied_addresses = None
        error_count = sum(
            1
            for issue in self.document.issues
            if issue.severity is ValidationSeverity.ERROR
        )
        return ChangeActionResult(
            message=(
                f"Loaded {self.document.kind}: {len(self.document.entries)} entr"
                f"{'y' if len(self.document.entries) == 1 else 'ies'}, "
                f"{error_count} error(s)"
            ),
            issues=list(self.document.issues),
            ok=not self.document.has_errors,
        )

    def load_text(
        self,
        text: str,
        a2l_context: Optional[dict] = None,
        *,
        preserve_source_path: bool = False,
    ) -> ChangeActionResult:
        """
        Summary:
            Parse a pasted or modal-edited v2 change/check document (raw JSON
            text) into the owned document, replacing it (LLR-014.2 paste seam,
            R-PUX2-007, R-PUX2-009) — the string-input sibling of :meth:`load`,
            feeding the SAME existing apply / containment / verify / save-back
            path with NO new write surface. A malformed paste comes back as a
            document carrying the collected findings (``MF-JSON-PARSE`` on a
            JSON-decode failure); the parser never raises.

        Args:
            text (str): The raw change-document text — parsed through
                ``changes.io.parse_change_document`` (collect-don't-abort).
            a2l_context (Optional[dict]): The declared A2L context for
                change-5 symbol resolution (batch-95 LLR-141) — forwarded to
                the parser; ``None`` refuses every symbol entry named (no
                implicit A2L).
            preserve_source_path (bool): Keyword-only. When ``True``, retains
                the outgoing document's ``source_path`` ONLY when the parsed
                document has no errors and keeps the same ``kind`` (never
                writing to disk; clearing ``source_path`` when ``kind``
                changes). Defaults to ``False``.

        Returns:
            ChangeActionResult: ``ok`` is ``True`` when the document parsed
            with no ERROR finding; ``message`` reports the kind / entry /
            error counts; ``issues`` carries every collected finding.

        Data Flow:
            - Delegate to ``parse_change_document`` (collect-don't-abort) and
              snapshot outgoing ``self.document`` via ``_push_history()``.
            - Retain outgoing ``source_path`` only under the strict
              ``preserve_source_path`` + error-free + matching-kind guard.
            - Replace ``self.document``, reset ``last_summary`` and
              ``_applied_addresses``, and invalidate any active check run via
              ``end_check_run()``.

        Dependencies:
            Uses:
                - parse_change_document
                - _push_history / end_check_run
            Used by:
                - app.py ``parse_paste`` and ``_apply_changeset_json_edit``
        """
        document = parse_change_document(
            text, a2l_context=a2l_context, preserve_funnel=True
        )
        outgoing = self.document
        # US-068a / LLR-068a.1: snapshot the outgoing document before the
        # replace, so an undo can restore the pre-paste / pre-edit change-set.
        self._push_history()
        self.document = document
        if self.document.entries:
            self._refresh_funnel_issues(
                a2l_context=a2l_context, clear_stale_meta=False
            )
        if (
            preserve_source_path
            and not self.document.has_errors
            and self.document.kind == outgoing.kind
        ):
            self.document.source_path = outgoing.source_path
        else:
            self.document.source_path = None
        self.last_summary = None
        # HLR-157: same invalidation as load — fresh document, no apply.
        self._applied_addresses = None
        # R-PUX2-007 / R-PUX2-009: invalidate any active check run on replace.
        self.end_check_run()
        error_count = sum(
            1
            for issue in self.document.issues
            if issue.severity is ValidationSeverity.ERROR
        )
        return ChangeActionResult(
            message=(
                f"Loaded {self.document.kind}: {len(self.document.entries)} entr"
                f"{'y' if len(self.document.entries) == 1 else 'ies'}, "
                f"{error_count} error(s)"
            ),
            issues=list(self.document.issues),
            ok=not self.document.has_errors,
        )

    def validate(
        self,
        ranges: Optional[Sequence[Tuple[int, int]]],
        a2l_context: Optional[dict] = None,
    ) -> ChangeActionResult:
        """
        Summary:
            Re-validate the owned document: recompute intra-document
            collision and Funnel integrity findings over the current entries
            and stamp each entry's image-containment status.
        """
        retained = [
            issue
            for issue in self.document.issues
            if issue.code != CHG_COLLISION
            and issue.code not in _FUNNEL_RECOMPUTED_CODES
        ]
        self.document.issues = (
            retained
            + collision_issues(self.document.entries)
            + self.validate_funnel_bindings(a2l_context=a2l_context)
        )
        classify_containment(self.document, ranges)
        error_count = sum(
            1
            for issue in self.document.issues
            if issue.severity is ValidationSeverity.ERROR
        )
        warning_count = sum(
            1
            for issue in self.document.issues
            if issue.severity is ValidationSeverity.WARNING
        )
        return ChangeActionResult(
            message=(
                f"Validate: {len(self.document.entries)} entr"
                f"{'y' if len(self.document.entries) == 1 else 'ies'}, "
                f"{error_count} error(s), {warning_count} warning(s)"
            ),
            issues=list(self.document.issues),
            ok=not self.document.has_errors,
        )

    def save(
        self,
        base_dir: Path,
        file_name: str = DEFAULT_CHANGE_FILE_NAME,
        dest_dir: Optional[Path] = None,
    ) -> ChangeActionResult:
        """
        Summary:
            Write the owned document to a v2 JSON file inside the work area
            via ``write_change_document`` (LLR-003.4 save; canonical wire
            grammar, staged containment). Change 1 (HLR-138) threads the
            scoped home through: with a project the caller passes
            ``<project>/patches/`` (or ``<project>/checks/`` for a check
            document) so the NEW artifact defaults into the project; without
            one the COMMON ``workarea/patches/`` home is kept.

        Args:
            base_dir (Path): The app base directory whose
                ``.s19tool/workarea/`` is the containment root.
            file_name (str): The desired file name; a collision is
                dedup-suffixed by the writer — never a silent clobber.
            dest_dir (Optional[Path]): The change-1 scoped home — ``None``
                keeps the COMMON patches library; a project home redirects
                the write INTO the project (same containment-checked
                placement).

        Returns:
            ChangeActionResult: ``ok`` is ``True`` with the written path in
            ``message`` when a file was produced; ``False`` when the write
            target failed work-area containment validation.

        Dependencies:
            Uses:
                - write_change_document
            Used by:
                - app.py ``save_doc`` action routing
        """
        path, issues = write_change_document(
            self.document, base_dir, file_name=file_name, dest_dir=dest_dir
        )
        if path is None:
            return ChangeActionResult(
                message="Change-set write rejected - see issues",
                issues=issues,
                ok=False,
            )
        return ChangeActionResult(
            message=f"Saved change-set to {path.name}",
            issues=issues,
            ok=True,
        )

    # ------------------------------------------------------------------
    # Apply + save-back (LLR-002.7 service half)
    # ------------------------------------------------------------------

    def _note_image(self, mem_map: Optional[Dict[int, int]]) -> None:
        """
        Summary:
            Bind the journal to the image dict an apply/save is about to
            mutate, resetting the journal when the dict OBJECT differs from
            the bound one (batch-99 HLR-157: a new file was loaded). Every
            load path funnels through one install point and the MAC-merge
            paths reuse the live dict, so dict identity is the image
            identity on this seam; the service holds a strong reference, so
            CPython cannot recycle a freed dict's ``id()`` under the
            comparison (the LLR-077.2 id-reuse lesson).

        Args:
            mem_map (Optional[Dict[int, int]]): The image map about to be
                mutated; ``None`` (no image) is a no-op.

        Data Flow:
            - ``None`` → return.
            - Bound dict differs → clear the journal and invalidate the
              applied-addresses set: the source bytes describe the previous
              file, and restoring them into the new image would corrupt it.
            - (Re)bind :attr:`_image_map`.

        Dependencies:
            Used by:
                - apply / save_patched
        """
        if mem_map is None:
            return
        if self._image_map is not None and mem_map is not self._image_map:
            self._journal.clear()
            self._applied_addresses = None
        self._image_map = mem_map

    def _restore_journal(self, mem_map: Optional[Dict[int, int]]) -> None:
        """
        Summary:
            Restore every journaled address to its source byte, IN PLACE in
            the given dict (LLR-157.1: aliases hold it — the app.py merge
            points reuse one dict object — so a restore that rebound the
            dict would leave every alias stale), then clear the journal.

        Args:
            mem_map (Optional[Dict[int, int]]): The image map to restore;
                ``None`` (no image) is a no-op.

        Data Flow:
            - For each ``address → byte`` in :attr:`_journal`:
              ``mem_map[address] = byte`` (in place), then clear the journal.

        Dependencies:
            Used by:
                - apply / save_patched
        """
        if mem_map is None:
            return
        for address, byte in self._journal.items():
            mem_map[address] = byte
        self._journal.clear()

    def _capture_journal(self, mem_map: Optional[Dict[int, int]]) -> None:
        """
        Summary:
            Record the source byte of every document entry's span BEFORE the
            engine writes (LLR-157.1/.4): this runs after
            :meth:`_restore_journal`, so the live bytes at these addresses
            ARE the source bytes, and the engine's ``before_bytes`` capture
            — reading the same live map — records the source byte even on a
            repeated apply. Only addresses present in the image are read;
            capturing a blocked/skipped entry's span is harmless, because
            the byte stored is the live byte and the restore writes it back
            unchanged.

        Args:
            mem_map (Optional[Dict[int, int]]): The image map about to be
                written; ``None`` (no image) is a no-op.

        Data Flow:
            - For each document entry's addressed span:
              ``self._journal.setdefault(address, mem_map[address])`` for
              every in-image address (``setdefault``: the first write wins —
              a span overlap must never overwrite an earlier entry's
              source byte with a sibling's write).

        Dependencies:
            Used by:
                - apply / save_patched
        """
        if mem_map is None:
            return
        for entry in self.document.entries:
            start, end = entry.addressed_range
            for address in range(start, end):
                if address in mem_map:
                    self._journal.setdefault(address, mem_map[address])

    def source_image_view(
        self, mem_map: Optional[Dict[int, int]]
    ) -> Optional[Mapping[int, int]]:
        """
        Summary:
            The read-only "before" view of the image for the Patch Editor's
            before/after strip (LLR-157.4): the live map with every
            journaled address overlaid by its SOURCE byte. With an empty
            journal (fresh load, nothing applied yet) the live map itself
            is returned — no wrapper allocation on the hot no-op path.
            The overlay is only built over the map the journal is BOUND
            to (:attr:`_image_map`): a different dict means a new file was
            loaded and no apply/save has rebound the journal yet, and the
            journaled source bytes describe the PREVIOUS image — the view
            passes the given map through unchanged and rebinds (review
            round 1, finding F2), so the strip never paints the old file's
            bytes after a new load.

        Args:
            mem_map (Optional[Dict[int, int]]): The live image map;
                ``None`` (no image) passes through.

        Returns:
            Optional[Mapping[int, int]]: ``None`` when ``mem_map`` is
                ``None``; ``mem_map`` itself when the journal is empty or
                bound to a different dict; else a
                :class:`_SourceOverlayMap` over both. Callers must treat
                the result as read-only.

        Dependencies:
            Used by:
                - app.py (the Patch Editor panel's strip map push)
        """
        if mem_map is None:
            return None
        if mem_map is not self._image_map:
            # A map the journal is not bound to: rebind (clears the journal
            # and the applied-addresses set — they describe the previous
            # image) and pass the given map through untouched.
            self._note_image(mem_map)
            return mem_map
        if not self._journal:
            return mem_map
        return _SourceOverlayMap(mem_map, self._journal)

    def apply(
        self,
        mem_map: Optional[Dict[int, int]],
        ranges: Optional[Sequence[Tuple[int, int]]],
        mac_records: Optional[Sequence[dict]],
        a2l_tags: Optional[Sequence[dict]],
        *,
        variant_id: Optional[str] = None,
        a2l_context: Optional[dict] = None,
    ) -> ChangeSummary:
        """
        Summary:
            Apply the owned document to the loaded image via the E2 engine
            and record the resulting :class:`ChangeSummary` (LLR-003.4
            apply). Before the engine runs, the batch-99 editor-image
            journal is restored in place, so the image the engine sees is
            the SOURCE plus the current document's entries — never the
            residue of an earlier apply (HLR-157 / LLR-157.1) — and the
            summary's ``before_bytes`` is the source byte even on a
            repeated apply (LLR-157.4). Collision findings are refreshed
            first so the apply gate judges the document's current entries.

        Args:
            mem_map (Optional[Dict[int, int]]): ``LoadedFile.mem_map`` —
                mutated in place at applied entries' addresses; ``None``
                when no image is loaded.
            ranges (Optional[Sequence[Tuple[int, int]]]): The image's
                contiguous ranges; ``None`` = no image.
            mac_records (Optional[Sequence[dict]]): Parsed MAC records for
                the informative linkage classification.
            a2l_tags (Optional[Sequence[dict]]): Enriched A2L tags for the
                linkage classification.
            variant_id (Optional[str]): The variant identifier recorded in
                the summary (the loaded file's stem until US-005 lands).

        Returns:
            ChangeSummary: The engine's summary — disposition counts,
            per-entry before/after records, linkage, and the document's
            declaration faults (LLR-002.8). Stored as ``last_summary`` so
            the save-back flow can stamp ``saved_path``.

        Data Flow:
            - Re-derive the image FIRST (batch-99 HLR-157): bind the journal
              to this map (:meth:`_note_image`), restore every journaled
              address to its source byte in place, and journal the source
              bytes of the spans about to be written — so the engine's
              ``before_bytes`` is the source byte even on a repeated apply.
            - Refresh collisions (the :meth:`validate` rule) so an
              interactively created collision blocks the apply.
            - Delegate to ``apply_change_document``; store and return the
              summary; record its applied addresses as the pre-save applied
              set (LLR-157.2 naming source).

        Dependencies:
            Uses:
                - apply_change_document / collision_issues
                - _note_image / _restore_journal / _capture_journal
            Used by:
                - app.py ``apply_doc`` action routing
        """
        self._note_image(mem_map)
        self._restore_journal(mem_map)
        self._capture_journal(mem_map)
        retained = [
            issue
            for issue in self.document.issues
            if issue.code != CHG_COLLISION
            and issue.code not in _FUNNEL_RECOMPUTED_CODES
        ]
        self.document.issues = (
            retained
            + collision_issues(self.document.entries)
            + self.validate_funnel_bindings(a2l_context=a2l_context)
        )
        summary = apply_change_document(
            self.document,
            mem_map,
            ranges,
            mac_records,
            a2l_tags,
            variant_id=variant_id,
        )
        self.last_summary = summary
        self._applied_addresses = frozenset(
            record.address_start
            for record in summary.entries
            if record.disposition == DISPOSITION_APPLIED
        )
        return summary

    # ------------------------------------------------------------------
    # Batch-100 save steps — the ``save_patched`` split (B100-I15), the
    # source pre-check (B100-I5) and the saved-state record (B100-I18)
    # ------------------------------------------------------------------

    def image_differs_from_source(
        self, mem_map: Optional[Dict[int, int]]
    ) -> bool:
        """
        Summary:
            The fast path into Save project's emit decision (B100-I5,
            LLR-167.1): true iff the journal is bound to this dict and some
            journaled address now holds a byte other than its source byte.
            It only starts the re-derive and comparison early; it never
            decides copy by itself.

        Args:
            mem_map (Optional[Dict[int, int]]): The session image map.

        Returns:
            bool: ``False`` for ``None`` or a dict the journal is not bound
                to. Cost O(journaled addresses); ``mem_map`` is never
                iterated or written.

        Data Flow:
            - Only a dict the journal is bound to can differ.
            - Compare each journaled address's live byte with its source
              byte; the first difference answers ``True``.

        Dependencies:
            Uses:
                - the journal (``_journal`` / ``_image_map``)
            Used by:
                - S19TuiApp._decide_project_image
                - S19TuiApp._handle_save_dialog (the commit's record rule)
        """
        if mem_map is None or mem_map is not self._image_map:
            return False
        return any(
            mem_map.get(address) != byte
            for address, byte in self._journal.items()
        )

    def mark_saved(self, mem_map: Optional[Dict[int, int]]) -> None:
        """
        Summary:
            Record the saved image state (B100-I18, LLR-167.5): the bytes of
            the journaled addresses as just loaded or written. Called after
            a load, a successful save-back and a successful Save project.

        Args:
            mem_map (Optional[Dict[int, int]]): The session image map, which
                now equals what was loaded or written.

        Returns:
            None. Cost O(journaled addresses).

        Data Flow:
            - Remember which dict was recorded.
            - Keep the byte of every journaled address it holds; a dict
              the journal is not bound to records no byte.

        Dependencies:
            Uses:
                - the journal (``_journal`` / ``_image_map``)
            Used by:
                - S19TuiApp._apply_prepared_load (a NEW image dict only)
                - S19TuiApp.on_patch_editor_panel_save_back_decision
                - S19TuiApp._handle_save_dialog (the commit)
        """
        self._saved_map = mem_map
        if mem_map is None or mem_map is not self._image_map:
            self._saved_bytes = {}
            return
        self._saved_bytes = {
            address: mem_map[address]
            for address in self._journal
            if address in mem_map
        }

    def differs_from_last_saved(
        self, mem_map: Optional[Dict[int, int]]
    ) -> bool:
        """
        Summary:
            The unsaved-state predicate (B100-I18, LLR-167.5): whether any
            journaled or recorded address now holds a byte other than the
            one last loaded or written. It decides the load question and the
            Save summary's pending line, and nothing else — never the emit
            decision (A-08).

        Args:
            mem_map (Optional[Dict[int, int]]): The session image map.

        Returns:
            bool: ``False`` for ``None``. A journaled address that was not
                recorded held its source byte at the last record, so it is
                compared with the journal's source byte. Cost O(journaled +
                recorded addresses); ``mem_map`` is never iterated.

        Data Flow:
            - The recorded bytes count only for the dict that was recorded;
              the journal only for the dict it is bound to.
            - Any recorded address now holding another byte → ``True``.
            - Any journaled, unrecorded address no longer holding its
              source byte → ``True``.

        Dependencies:
            Uses:
                - mark_saved's record; the journal
            Used by:
                - the Inc 10 load question (no app caller before it)
                - tests/test_b100_save_image.py (TC-B100-58)
        """
        if mem_map is None:
            return False
        recorded = self._saved_bytes if mem_map is self._saved_map else {}
        journal = self._journal if mem_map is self._image_map else {}
        for address, byte in recorded.items():
            if mem_map.get(address) != byte:
                return True
        for address, source_byte in journal.items():
            if address not in recorded and mem_map.get(address) != source_byte:
                return True
        return False

    def save_entry_split(self) -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
        """
        Summary:
            Split the document's entries, in document order, into those the
            last apply applied and those never applied before this save —
            without storing anything (Save project decides on it before any
            folder exists, review F7).

        Returns:
            Tuple[Tuple[int, ...], Tuple[int, ...]]: ``(applied, not_applied)``
                addresses.

        Data Flow:
            - The applied set is the last apply's (empty after any
              invalidating document mutation).
            - Each document entry goes to one side by its address.

        Dependencies:
            Uses:
                - ``document.entries`` / ``_applied_addresses``
            Used by:
                - record_save_entries
                - S19TuiApp._decide_project_image
        """
        applied_before = self._applied_addresses or frozenset()
        applied = tuple(
            entry.address
            for entry in self.document.entries
            if entry.address in applied_before
        )
        not_applied = tuple(
            entry.address
            for entry in self.document.entries
            if entry.address not in applied_before
        )
        return applied, not_applied

    def record_save_entries(self) -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
        """
        Summary:
            Store :meth:`save_entry_split` on :attr:`last_save_applied` /
            :attr:`last_save_not_applied` (PDR-UX-C6) — the inputs of the
            emit's message and of the verify line. Run right before the
            emit, while the applied set is still the last apply's.

        Returns:
            Tuple[Tuple[int, ...], Tuple[int, ...]]: ``(applied, not_applied)``
                addresses — the inputs of :func:`save_back_status_suffix`.

        Data Flow:
            - Compute the split; store both halves; return them.

        Dependencies:
            Uses:
                - save_entry_split
            Used by:
                - save_patched (the save-back)
                - S19TuiApp._handle_save_dialog (right before the emit)
        """
        self.last_save_applied, self.last_save_not_applied = (
            self.save_entry_split()
        )
        return self.last_save_applied, self.last_save_not_applied

    def rederive_for_save(
        self,
        copy: Dict[int, int],
        *,
        ranges: Optional[Sequence[Tuple[int, int]]],
        session_map: Optional[Dict[int, int]],
        mac_records: Optional[Sequence[dict]] = None,
        a2l_tags: Optional[Sequence[dict]] = None,
    ) -> Tuple[Dict[int, int], ChangeSummary]:
        """
        Summary:
            The re-derive half of the ``save_patched`` split (B100-I15,
            LLR-167.7): restore the journal onto ``copy`` and apply the
            current document to it, so ``copy`` becomes the source plus the
            document's current entries. The session map is never written.

        Args:
            copy (Dict[int, int]): A copy of the session map; written in
                place and returned.
            ranges (Optional[Sequence[Tuple[int, int]]]): The image ranges.
            session_map (Optional[Dict[int, int]]): The session map the copy
                was taken from — read only to tell whether the journal
                describes this image. A dict the journal is not bound to
                restores nothing (the copy is then the image as loaded).
            mac_records (Optional[Sequence[dict]]): Linkage input.
            a2l_tags (Optional[Sequence[dict]]): Linkage input.

        Returns:
            Tuple[Dict[int, int], ChangeSummary]: ``copy`` and the fresh
                summary. A blocked document (an ERROR finding, or a
                non-``change`` kind) writes nothing and every entry is
                ``blocked``.

        Data Flow:
            - Journal restore onto the copy, then the collision refresh the
              apply runs, then ``apply_change_document`` onto the copy.

        Dependencies:
            Uses:
                - collision_issues / apply_change_document
            Used by:
                - save_patched (the save-back)
                - S19TuiApp._decide_project_image
        """
        if session_map is not None and session_map is self._image_map:
            for address, byte in self._journal.items():
                copy[address] = byte
        retained = [
            issue
            for issue in self.document.issues
            if issue.code != CHG_COLLISION
            and issue.code not in _FUNNEL_RECOMPUTED_CODES
        ]
        self.document.issues = (
            retained
            + collision_issues(self.document.entries)
            + self.validate_funnel_bindings(_ignore_missing_a2l=True)
        )
        prior = self.last_summary
        summary = apply_change_document(
            self.document,
            copy,
            ranges,
            mac_records,
            a2l_tags,
            variant_id=prior.variant_id if prior is not None else None,
        )
        return copy, summary

    def rederived_differs_from_source(
        self, mem_map: Dict[int, int], derived: Dict[int, int]
    ) -> bool:
        """
        Summary:
            Save project's emit decision on data (LLR-167.1): whether the
            re-derived image holds, at any address the document addresses,
            a byte other than the source's. Outside those addresses the
            re-derived copy equals the source by construction (the journal
            restore), so the comparison is complete.

        Args:
            mem_map (Dict[int, int]): The session map (read only).
            derived (Dict[int, int]): The copy :meth:`rederive_for_save`
                returned.

        Returns:
            bool: ``True`` iff the data differs — Save project emits.

        Data Flow:
            - For each document entry, walk its addressed span.
            - The source byte is the journal's (when bound) or the live
              byte; the first re-derived byte that differs answers ``True``.

        Dependencies:
            Uses:
                - the journal; ``document.entries``
            Used by:
                - S19TuiApp._decide_project_image
        """
        journal = self._journal if mem_map is self._image_map else {}
        for entry in self.document.entries:
            start, end = entry.addressed_range
            for address in range(start, end):
                if address not in derived:
                    continue
                source_byte = journal.get(address, mem_map.get(address))
                if derived[address] != source_byte:
                    return True
        return False

    def adopt_rederived(
        self,
        mem_map: Dict[int, int],
        derived: Dict[int, int],
        summary: Optional[ChangeSummary] = None,
    ) -> None:
        """
        Summary:
            The in-place view update of the split (LLR-157.1, LLR-167.2):
            write the re-derived bytes into the session map IN PLACE (aliases
            hold the dict) and re-journal the source bytes of the document's
            spans — the same end state the pre-split ``save_patched`` left.

        Args:
            mem_map (Dict[int, int]): The session map, written in place.
            derived (Dict[int, int]): The re-derived copy.
            summary (Optional[ChangeSummary]): When given, it becomes
                :attr:`last_summary` and its applied entries the applied
                set (Save project's commit); ``None`` leaves both to the
                caller (``save_patched``'s reuse rule).

        Returns:
            None. Cost O(journaled addresses + document spans).

        Data Flow:
            - Bind the journal to ``mem_map``.
            - Build the new journal: each document-span address keeps its
              source byte (the old journal's, else the live byte).
            - Write the re-derived byte at every old or new journaled
              address, then swap the journal in.
            - With a summary: it becomes :attr:`last_summary` and its
              applied entries the applied set.

        Dependencies:
            Uses:
                - _note_image
            Used by:
                - save_patched (the save-back)
                - S19TuiApp._handle_save_dialog (only after project.json is
                  written)
        """
        self._note_image(mem_map)
        journal: Dict[int, int] = {}
        for entry in self.document.entries:
            start, end = entry.addressed_range
            for address in range(start, end):
                if address in mem_map:
                    journal.setdefault(
                        address, self._journal.get(address, mem_map[address])
                    )
        for address in set(self._journal) | set(journal):
            mem_map[address] = derived[address]
        self._journal.clear()
        self._journal.update(journal)
        if summary is not None:
            self.last_summary = summary
            self._applied_addresses = frozenset(
                record.address_start
                for record in summary.entries
                if record.disposition == DISPOSITION_APPLIED
            )

    def emit_and_verify(
        self,
        image: Dict[int, int],
        ranges: Sequence[Tuple[int, int]],
        dest_dir: Path,
        filename: str,
        *,
        source_kind: str,
        bytes_per_line: int = 32,
        s0_header: bytes | None = None,
        source_image_path: Optional[Path] = None,
        summary: Optional[ChangeSummary] = None,
        workarea_root: Optional[Path] = None,
        on_placed: Optional[Callable[[PlacementResult], None]] = None,
        s0_header_from_name: Optional[Callable[[str], bytes]] = None,
    ) -> ChangeActionResult:
        """
        Summary:
            The emit-and-verify half of the ``save_patched`` split
            (B100-I15, LLR-167.7): emit ``image`` through
            ``save_patched_image`` (placed by ``place_into_workarea``),
            stamp the saved path and the source image on the summary, and
            verify the written file against ``image``.

        Args:
            image (Dict[int, int]): The image to emit (read only).
            ranges (Sequence[Tuple[int, int]]): The image ranges.
            dest_dir (Path): The destination folder, UNRESOLVED.
            filename (str): The requested file name.
            source_kind (str): ``"s19"`` or ``"hex"``; others are refused.
            bytes_per_line (int): S19 record width, ``{16, 32}``.
            s0_header (bytes | None): S19 header payload, or ``None``.
            source_image_path (Optional[Path]): The image the map was
                loaded from (the LLR-038.2 provenance stamp).
            summary (Optional[ChangeSummary]): The summary to stamp;
                ``None`` stamps :attr:`last_summary`.
            workarea_root (Optional[Path]): This app's work-area root; the
                staging root comes from the destination guard (SEC-4).
            on_placed (Optional[Callable[[PlacementResult], None]]): Told
                the placement's result the moment it lands (LED .53).
            s0_header_from_name (Optional[Callable[[str], bytes]]): The
                written-name S0 rule for ``save_patched_image``.

        Returns:
            ChangeActionResult: ``ok`` with the written name and the
                :func:`save_back_status_suffix` of :attr:`last_save_applied`
                / :attr:`last_save_not_applied`, or ``ok=False`` with the
                refusal findings.

        Raises:
            OSError: The verify re-read of the landed file failed. The
                placement has already been reported through ``on_placed``,
                so the caller's rollback can remove it.

        Data Flow:
            - Precondition: :meth:`record_save_entries` ran for this save
              (the ``ok`` message reads its two tuples).
            - Emit and place through ``save_patched_image``; the landing is
              reported through ``on_placed`` before anything else runs.
            - Stamp the saved path and the source image on the summary.
            - Re-read the written file and diff it against ``image``; the
              ``VerifyResult`` rides the summary (collect-don't-abort).

        Dependencies:
            Uses:
                - save_patched_image / verify_written_image
                - save_back_status_suffix
            Used by:
                - save_patched (the save-back)
                - S19TuiApp._handle_save_dialog (Save project's emit row)
        """
        stamped = summary if summary is not None else self.last_summary
        path, issues = save_patched_image(
            image,
            ranges,
            dest_dir,
            filename,
            source_kind=source_kind,
            bytes_per_line=bytes_per_line,
            s0_header=s0_header,
            workarea_root=workarea_root,
            on_placed=on_placed,
            s0_header_from_name=s0_header_from_name,
        )
        if stamped is not None:
            stamped.saved_path = path
            stamped.source_image_path = source_image_path
        if path is None:
            return ChangeActionResult(
                message="Patched image not saved - see issues",
                issues=issues,
                ok=False,
            )
        # Verify-on-save (HLR-003, §6.2 C-10 back-compatible carrier): re-read
        # the just-written file and diff it against the intended map. The
        # VerifyResult rides the saved summary — save_patched_image's 2-tuple
        # return is untouched (M-1). collect-don't-abort: a mismatch never
        # unlinks the written file; surfacing is the TUI's job (HLR-004, I4).
        verify = verify_written_image(path, image, source_kind)
        if stamped is not None:
            stamped.verify_result = verify
        return ChangeActionResult(
            message=(
                f"Patched image saved as {path.name}"
                f"{save_back_status_suffix(self.last_save_applied, self.last_save_not_applied)}"
            ),
            issues=issues,
            ok=True,
        )

    def save_patched(
        self,
        mem_map: Dict[int, int],
        ranges: Sequence[Tuple[int, int]],
        dest_dir: Path,
        filename: str,
        *,
        source_kind: str,
        bytes_per_line: int = 32,
        s0_header: bytes | None = None,
        source_image_path: Optional[Path] = None,
        mac_records: Optional[Sequence[dict]] = None,
        a2l_tags: Optional[Sequence[dict]] = None,
        workarea_root: Optional[Path] = None,
        s0_header_from_name: Optional[Callable[[str], bytes]] = None,
    ) -> ChangeActionResult:
        """
        Summary:
            Re-derive the image from every entry currently in the document
            and persist THAT image under the operator-confirmed filename
            (batch-99 HLR-157 / LLR-157.2): the journal is restored in
            place, the current document is re-applied, and the emitted file
            is the source plus the current document — never the stale
            residue of an undone, removed or edited entry (premise P-6).
            The summary is re-derived with the image UNLESS the document is
            still exactly the one the last apply applied (then the existing
            ``last_summary`` is kept — same entries, linkage and provenance
            — and only the save stamps ride it); either way the saved
            summary lists exactly the entries the image holds. The status
            names each entry that had not been applied before the save
            (added after the last apply) via :func:`save_back_status_suffix`,
            carried on the result message AND on
            :attr:`last_save_applied` / :attr:`last_save_not_applied` for
            the app's verify-suffixed final status (PDR-UX-C6). Stamps the
            written path onto the summary's ``saved_path`` (and the caller's
            source image onto ``source_image_path`` — the LLR-038.2 B-2
            provenance stamp), then verify-on-save: re-read the written
            file and diff it against the intended map, stamping the
            ``VerifyResult`` onto the summary (HLR-002 service half + HLR-003
            wiring, §6.2 C-10 back-compatible carrier). The F-S-01 sanitizer
            and the staged containment live in the engine;
            ``save_patched_image``'s 2-tuple return is unchanged (M-1).

        Args:
            mem_map (Dict[int, int]): The loaded image's address-to-byte
                map — mutated in place by the re-derivation (journal restore
                + document re-apply), so the image stays consistent with
                what was written.
            ranges (Sequence[Tuple[int, int]]): The image's contiguous
                ranges.
            dest_dir (Path): The active project directory (or the work-area
                root when no project is active).
            filename (str): The operator-typed target name — sanitized /
                refused by the engine (F-S-01).
            source_kind (str): ``LoadedFile.file_type``; ``"s19"`` and
                ``"hex"`` are persisted (US-008), any other source (e.g.
                ``"mac"``) is refused with ``CHG-HEX-SAVE-UNSUPPORTED``.
            bytes_per_line (int): Data bytes per emitted S19 record,
                ``{16, 32}`` (default 32); forwarded to ``save_patched_image``
                and applied on the S19 branch only (LLR-015.3).
            s0_header (bytes | None): Optional populated S0 header, forwarded
                to ``save_patched_image`` and applied on the S19 branch only
                (LLR-015.3).
            source_image_path (Optional[Path]): The image file this patched
                map was loaded from (``LoadedFile.path``; the app handler
                passes it at I4) — stamped onto
                ``last_summary.source_image_path`` beside ``saved_path`` so
                the before/after composer can detect a stale summary
                (LLR-038.2, B-2). Runtime-only: never serialized by
                ``ChangeSummary.to_dict``.
            mac_records (Optional[Sequence[dict]]): Parsed MAC records for
                the re-derived summary's linkage classification (the app
                passes ``LoadedFile.mac_records``); ``None`` gives the
                standalone classification (existing direct callers).
            a2l_tags (Optional[Sequence[dict]]): Enriched A2L tags for the
                re-derived summary's linkage; ``None`` gives standalone.
            workarea_root (Optional[Path]): This app's work-area root
                (SEC-4, LED .56): the emit's staging root comes from the
                destination guard with this root, never from a resolved
                ``dest_dir``. ``None`` derives it from ``dest_dir``'s own
                textual path.
            s0_header_from_name (Optional[Callable[[str], bytes]]): The
                written-name S0 rule, forwarded to ``save_patched_image``
                (R-S19-S0HEADER-001.2; S19 branch only).

        Returns:
            ChangeActionResult: ``ok`` ``True`` with the written file name
            and the applied / not-applied suffix in ``message`` when the
            image was persisted; ``False`` with the refusal findings
            otherwise (``saved_path`` stays ``None``) — including when the
            re-derived apply blocks every entry (a collision the apply
            would refuse): then NOTHING is written and ``message`` names
            the blocked count.

        Dependencies:
            Uses:
                - record_save_entries / rederive_for_save /
                  adopt_rederived / emit_and_verify (the B100-I15 split)
            Used by:
                - app.py save-back confirm handling
        """
        # B100-I15: the composition of the split — the naming, the
        # re-derive onto a copy, the in-place view update, the reuse rule,
        # then the emit-and-verify — so B99-I7's rule is unchanged.
        self.record_save_entries()
        derived, fresh = self.rederive_for_save(
            dict(mem_map),
            ranges=ranges,
            session_map=mem_map,
            mac_records=mac_records,
            a2l_tags=a2l_tags,
        )
        self.adopt_rederived(mem_map, derived)
        blocked = fresh.counts[DISPOSITION_BLOCKED]
        if blocked:
            # A blocked document saves nothing and says why — the same gate
            # the apply presents: zero entry bytes reach the file.
            self.last_summary = fresh
            return ChangeActionResult(
                message=(
                    f"Patched image not saved - {blocked} entr"
                    f"{'y' if blocked == 1 else 'ies'} blocked - see issues"
                ),
                issues=list(self.document.issues),
                ok=False,
            )
        # Keep the existing summary when the document is still exactly the
        # one the last apply applied (the invalidating mutations clear
        # _applied_addresses; an add changes the address set) — same entries,
        # linkage and provenance, and the apply-time before_bytes already are
        # source bytes thanks to the journal. Otherwise the fresh summary —
        # built over the just re-derived image — becomes the saved summary,
        # listing exactly the entries the image holds.
        prior = self.last_summary
        reuse_summary = (
            prior is not None
            and self._applied_addresses is not None
            and {entry.address for entry in self.document.entries}
            == set(self._applied_addresses)
        )
        summary = prior if reuse_summary else fresh
        self.last_summary = summary
        self._applied_addresses = frozenset(
            record.address_start
            for record in summary.entries
            if record.disposition == DISPOSITION_APPLIED
        )
        return self.emit_and_verify(
            mem_map,
            ranges,
            dest_dir,
            filename,
            source_kind=source_kind,
            bytes_per_line=bytes_per_line,
            s0_header=s0_header,
            source_image_path=source_image_path,
            workarea_root=workarea_root,
            s0_header_from_name=s0_header_from_name,
        )

    # ------------------------------------------------------------------
    # Run checks — the E4 engine through the injectable seam (LLR-004.5)
    # ------------------------------------------------------------------

    def _format_check_message(self, result: object) -> Tuple[str, bool]:
        """Format the canonical check-run status sentence and ok flag (shared)."""
        aggregates = dict(getattr(result, "aggregates", {}) or {})
        passed = int(aggregates.get("passed", 0))
        failed = int(aggregates.get("failed", 0))
        uncheckable = int(aggregates.get("uncheckable", 0))
        blocked_reason = getattr(result, "run_blocked_reason", None)
        if blocked_reason:
            return (
                f"Checks: not run — {blocked_reason} "
                f"({passed} passed, {failed} failed, "
                f"{uncheckable} uncheckable)",
                False,
            )
        return (
            f"Checks: {passed} passed, {failed} failed, "
            f"{uncheckable} uncheckable",
            failed == 0,
        )

    def run_checks(
        self,
        mem_map: Optional[Dict[int, int]],
        ranges: Optional[Sequence[Tuple[int, int]]],
        mac_records: Optional[Sequence[dict]] = None,
        a2l_tags: Optional[Sequence[dict]] = None,
    ) -> ChangeActionResult:
        """
        Summary:
            Execute the owned check document through the ``check_runner``
            seam (LLR-004.5) — the real E4 engine
            (``changes.check.run_check_document``) by default, injectable
            for tests.

        Args:
            mem_map (Optional[Dict[int, int]]): The loaded image's
                address-to-byte map (never mutated by a check run —
                LLR-004.2).
            ranges (Optional[Sequence[Tuple[int, int]]]): The image's
                contiguous ranges.
            mac_records (Optional[Sequence[dict]]): Parsed MAC records for
                linkage.
            a2l_tags (Optional[Sequence[dict]]): Enriched A2L tags for
                linkage.

        Returns:
            ChangeActionResult: The three aggregate counts in ``message``
            (the LLR-004.5 status line), ``ok`` ``True`` when nothing
            failed, the result's carried ``issues`` (B-2), and the result
            object stored as ``last_check_result`` for :meth:`check_rows`.

        Data Flow:
            - Call ``check_runner(document, mem_map, ranges, mac_records,
              a2l_tags)``; store the result; read its ``aggregates``
              mapping for the status counts; store the composed status
              message in ``_last_check_message`` for :meth:`check_status_line`.

        Dependencies:
            Uses:
                - self.check_runner (run_check_document by default)
            Used by:
                - app.py ``run_checks`` action routing

        Note (batch-33 LLR-051.4): on a BLOCKED run
            (``run_blocked_reason`` set on the engine result) the
            message is ``Checks: not run — {reason} ({counts})`` and
            ``ok`` is ``False``; on a runnable run the message stays
            the three-count line and ``ok`` is ``failed == 0``.
        """
        result = self.check_runner(
            self.document, mem_map, ranges, mac_records, a2l_tags
        )
        self.last_check_result = result
        # LLR-077.2: stamp the result with the INPUTS it was run over, so the
        # glyph can refuse to describe a document or an image it never saw.
        self._last_check_stamp = (
            self._document_signature(),
            self.image_generation,
        )
        self._active_checks_view_source = "patch"
        message, ok = self._format_check_message(result)
        self._last_check_message = message
        return ChangeActionResult(
            message=message,
            issues=list(getattr(result, "issues", []) or []),
            ok=ok,
        )

    def publish_external_check_result(
        self,
        result: object,
        *,
        source: str = "check_editor",
    ) -> str:
        """Publish an external verification result into the isolated Checks View slot (R-TB4.7).

        Never mutates ``last_check_result``, ``_last_check_stamp``, or
        ``_last_check_message``, so Patch Editor glyphs, Patch Checks rows/strip,
        Patch undo/redo, and Reports Hub snapshots stay 100% isolated.
        """
        if not isinstance(source, str):
            raise ValueError(f"invalid external check source: {source!r}")
        source_key = source.strip().lower()
        if not source_key or source_key == "patch":
            raise ValueError(f"invalid external check source: {source!r}")
        message, _ok = self._format_check_message(result)
        self._external_check_result = result
        self._external_check_source = source_key
        self._external_check_generation = self.image_generation
        self._active_checks_view_source = source_key
        return message

    def checks_view_is_current(self) -> bool:
        """Return whether the dedicated Checks screen has a live verification run (R-TB4.7)."""
        if self._active_checks_view_source not in ("", "patch"):
            return (
                self._external_check_result is not None
                and self._external_check_generation == self.image_generation
            )
        return self.check_run_is_current()

    def checks_view_aggregates(self) -> dict[str, int]:
        """Return aggregate counts for the dedicated Checks screen (R-TB4.7)."""
        if self._active_checks_view_source not in ("", "patch"):
            if not self.checks_view_is_current():
                return {key: 0 for key in CHECK_AGGREGATE_KEYS}
            aggregates = getattr(self._external_check_result, "aggregates", None) or {}
            return {key: int(aggregates.get(key, 0)) for key in CHECK_AGGREGATE_KEYS}
        return self.check_aggregates()

    def checks_view_display_rows(self) -> list[CheckDisplayRow]:
        """Return grouped display rows for the dedicated Checks screen (R-TB4.7)."""
        if self._active_checks_view_source not in ("", "patch"):
            if not self.checks_view_is_current():
                return []
            return self._display_rows_for_result(self._external_check_result)
        return self.check_display_rows()

    def check_run_is_current(self) -> bool:
        """
        Summary:
            Report whether the stored check result still describes the live
            document and the live image — the single "current run" gate every
            reader shares (Inc 6, I-1). The result is current only while it
            exists AND its two-part provenance stamp (document signature,
            image generation) still equals the live values. A document
            mutation, an image load, a MAC load or a project load changes one
            stamp part and therefore ends the run; an in-place write of the
            image's bytes ends it through :meth:`end_check_run`.

        Returns:
            bool: ``True`` while :attr:`last_check_result` is not ``None`` and
            :attr:`_last_check_stamp` equals ``(_document_signature(),
            image_generation)``; ``False`` before any run, after ``undo`` /
            ``redo`` / :meth:`end_check_run`, and on any stamp mismatch.

        Data Flow:
            - Compare the stored two-part stamp against the live
              ``_document_signature()`` and ``image_generation``.

        Dependencies:
            Uses:
                - _document_signature
            Used by:
                - check_status_line / check_aggregates / _check_glyphs
                - app.py ``_refresh_patch_checks_tab`` and ``update_checks_view``

        Example:
            >>> service = ChangeService()
            >>> service.check_run_is_current()
            False
        """
        return (
            self.last_check_result is not None
            and self._last_check_stamp
            == (self._document_signature(), self.image_generation)
        )

    def check_status_line(self) -> str:
        """
        Summary:
            Return the message the most recent check run returned — but ONLY
            while that run is still current (Inc 6, I-2). This is the one
            status source for the Checks tab when no result is current: an
            empty line tells the panel to paint the no-run state.

        Returns:
            str: ``_last_check_message`` while :meth:`check_run_is_current`;
            the empty string otherwise (before any run, after a load, an
            in-place write, or ``undo`` / ``redo``).

        Data Flow:
            - Gate on :meth:`check_run_is_current`; read
              ``_last_check_message``.

        Dependencies:
            Uses:
                - check_run_is_current
            Used by:
                - app.py ``_refresh_patch_checks_tab``

        Example:
            >>> service = ChangeService()
            >>> service.check_status_line()
            ''
        """
        if self.check_run_is_current():
            return self._last_check_message
        return ""

    def end_check_run(self) -> None:
        """
        Summary:
            End the current check run without touching the document, journal
            or provenance stamp (Inc 6, I-7). This is the reset an in-place
            write of the loaded image's bytes needs: the bytes the run read no
            longer describe the image, so the run must not be shown again.
            Idempotent — ending an already-ended (or never-started) run
            changes nothing.

        Returns:
            None

        Data Flow:
            - Set ``last_check_result = None`` and ``_last_check_message = ""``.
              The next :meth:`run_checks` starts a fresh run.

        Dependencies:
            Used by:
                - app.py ``_note_image_bytes_written`` (the Inc 5 in-place-write
                  seam, node #33)

        Example:
            >>> service = ChangeService()
            >>> service.end_check_run()
            >>> service.check_run_is_current()
            False
        """
        self.last_check_result = None
        self._last_check_message = ""
        self._external_check_result = None
        self._external_check_source = ""
        self._external_check_generation = None
        self._active_checks_view_source = ""

    def check_aggregates(self) -> dict[str, int]:
        """
        Summary:
            Return the last check run's three aggregate counts, or an
            all-zero mapping when no result is current — the CHECKS
            pass/fail strip's data source (LLR-078.2).

        Returns:
            dict[str, int]: Every key of :data:`CHECK_AGGREGATE_KEYS`
            (``passed`` / ``failed`` / ``uncheckable``) in canonical order,
            each an ``int``. Never partial: A3 guarantees the engine emits
            all three even at zero, and the ``.get(key, 0)`` default holds
            the contract if a duck-typed seam ever does not.

        Data Flow:
            - Read ``last_check_result.aggregates``; coerce each key to
              ``int``. ``not check_run_is_current()`` — no run yet, a stale
              provenance stamp, or an ``undo``/``redo`` / ``end_check_run``
              reset — yields the all-zero mapping, which is how the strip
              CLEARS: it rides the EXISTING reset rather than re-implementing
              invalidation.
            - The cleared mapping is deliberately indistinguishable from a
              0-entry run's aggregates: both are honestly "nothing passed,
              nothing failed, nothing was uncheckable".

        Dependencies:
            Uses:
                - CHECK_AGGREGATE_KEYS ; check_run_is_current ;
                  self.last_check_result
            Used by:
                - app.py, threaded into
                  ``PatchEditorPanel.refresh_check_results`` at BOTH call
                  sites (LLR-078.3)
                - tests/test_tui_patch_checks_strip.py

        Example:
            >>> service = ChangeService()
            >>> service.check_aggregates()
            {'passed': 0, 'failed': 0, 'uncheckable': 0}
        """
        if not self.check_run_is_current():
            return {key: 0 for key in CHECK_AGGREGATE_KEYS}
        result = self.last_check_result
        aggregates = getattr(result, "aggregates", None) or {}
        return {key: int(aggregates.get(key, 0)) for key in CHECK_AGGREGATE_KEYS}

    def check_rows(self) -> list[CheckResultRow]:
        """
        Summary:
            Shape the last check-run result into display rows, one per
            entry, coloured via ``css_class_for_severity`` (LLR-004.5:
            fail → ``sev-error``, uncheckable → ``sev-warning``, pass →
            ``sev-ok`` — the Phase-3 colour-policy decision).

        Returns:
            list[CheckResultRow]: One row per result entry in result order;
            empty when no check run happened (or the seam was unfilled).

        Data Flow:
            - Read the duck-shaped ``entries`` records of
              ``last_check_result`` (the LLR-004.3 per-entry field set);
              render address range, expected / actual hex, and the result
              token; map the token to a severity class. Uncheckable rows
              append the entry's ``reason`` in parentheses (batch-33
              LLR-051.5); pass/fail rows are unchanged.

        Dependencies:
            Uses:
                - css_class_for_severity / _CHECK_RESULT_SEVERITY
            Used by:
                - PatchEditorPanel.refresh_check_results (via app.py)
        """
        result = self.last_check_result
        if result is None:
            return []
        rows: list[CheckResultRow] = []
        for record in getattr(result, "entries", []) or []:
            token = str(getattr(record, "result", "uncheckable"))
            severity = _CHECK_RESULT_SEVERITY.get(
                token, ValidationSeverity.WARNING
            )
            start = int(getattr(record, "address_start", 0))
            end = int(getattr(record, "address_end", start + 1))
            expected = " ".join(
                f"{byte:02X}"
                for byte in (getattr(record, "expected_bytes", ()) or ())
            )
            actual_bytes = getattr(record, "actual_bytes", None)
            actual = (
                " ".join(f"{byte:02X}" for byte in actual_bytes)
                if actual_bytes is not None
                else "-"
            )
            # batch-33 (LLR-051.5 / AT-051a): every uncheckable row names
            # its reason; pass/fail rows are unchanged (reason is None).
            reason = getattr(record, "reason", None)
            suffix = f" ({reason})" if reason else ""
            rows.append(
                CheckResultRow(
                    text=(
                        f"0x{start:X}-0x{end - 1:X} expected [{expected}] "
                        f"actual [{actual}] -> {token}{suffix}"
                    ),
                    css_class=css_class_for_severity(severity),
                )
            )
        return rows

    def _display_rows_for_result(self, result: Optional[object]) -> list[CheckDisplayRow]:
        """Shape any check-run result object into grouped ``CheckDisplayRow`` records."""
        if result is None:
            return []
        rows: list[CheckDisplayRow] = []
        for record in getattr(result, "entries", []) or []:
            token = str(getattr(record, "result", "uncheckable"))
            severity = _CHECK_RESULT_SEVERITY.get(
                token, ValidationSeverity.WARNING
            )
            start = int(getattr(record, "address_start", 0))
            end = int(getattr(record, "address_end", start + 1))
            expected = " ".join(
                f"{byte:02X}"
                for byte in (getattr(record, "expected_bytes", ()) or ())
            )
            actual_bytes = getattr(record, "actual_bytes", None)
            actual = (
                " ".join(f"{byte:02X}" for byte in actual_bytes)
                if actual_bytes is not None
                else "-"
            )
            reason = getattr(record, "reason", None)
            suffix = f" ({reason})" if reason else ""
            rows.append(
                CheckDisplayRow(
                    result=token,
                    address=start,
                    text=(
                        f"0x{start:X}-0x{end - 1:X} expected [{expected}] "
                        f"actual [{actual}] -> {token}{suffix}"
                    ),
                    css_class=css_class_for_severity(severity),
                    linkage_symbol=getattr(record, "linkage_symbol", None),
                )
            )
        return rows

    def check_display_rows(self) -> list[CheckDisplayRow]:
        """
        Summary:
            Shape the last check-run result into GROUPED display rows for the
            dedicated CHECKS screen (batch-49, LLR-084.2), one per entry —
            each carrying the ``result`` token (grouping key), the entry's
            ``address_start`` (for the hex peek), a markup-safe row ``text``,
            the ``sev-*`` css class for the result, and the entry's
            ``linkage_symbol`` (rendered in its own cell). Distinct from the
            flat :meth:`check_rows` the Patch Editor renders: this exposes the
            per-entry ADDRESS and keeps ``linkage_symbol`` apart from ``text``
            so the CHECKS widget can group + peek + colour + C-17-render.

        Returns:
            list[CheckDisplayRow]: One :class:`CheckDisplayRow` per result
            entry in result order; empty when no check run is current
            (``last_check_result is None`` — no run yet, or an ``undo`` /
            ``redo`` reset it), mirroring :meth:`check_rows`.

        Data Flow:
            - Read the duck-shaped ``entries`` records of
              ``last_check_result`` (the LLR-004.3 per-entry field set); map
              each ``result`` token → severity via
              :data:`_CHECK_RESULT_SEVERITY` → ``css_class_for_severity``;
              compose ``text`` from the author-domain address range +
              expected / actual hex + the result token, appending the
              file-derived ``reason`` only when present (uncheckable rows).
              ``linkage_symbol`` rides its own field, never folded into
              ``text``.

        Dependencies:
            Uses:
                - css_class_for_severity / _CHECK_RESULT_SEVERITY
                - CheckDisplayRow
            Used by:
                - S19TuiApp.update_checks_view (batch-49 Inc-3)
                - tests/test_tui_checks_view.py

        Example:
            >>> service = ChangeService()
            >>> service.check_display_rows()
            []
        """
        return self._display_rows_for_result(self.last_check_result)

    # ------------------------------------------------------------------
    # Check-result provenance (batch-48 LLR-077.2)
    # ------------------------------------------------------------------

    def set_image_generation(self, generation: int) -> None:
        """
        Summary:
            Record which image generation is currently loaded (LLR-077.2).

            The token is OWNED BY ``app.py`` — a monotonic counter bumped on
            every image install — and pushed here so :meth:`rows` can tell a
            check result that describes the LIVE image from one that describes
            a previous load. This service is constructed once at app init and
            never rebuilt on load, so without this push a completed run
            outlives the image it was run against.

        Args:
            generation (int): The app's monotonic image-load counter. Values
                are compared for equality only; the service reads no meaning
                into the number itself.

        Returns:
            None

        Data Flow:
            - Store the token; :meth:`run_checks` snapshots it into
              ``_last_check_stamp``; :meth:`rows` compares live vs stamped.

        Dependencies:
            Used by:
                - ``S19TuiApp._apply_prepared_load`` (the single install
                  point every load path funnels through)

        Example:
            >>> service = ChangeService()
            >>> service.set_image_generation(1)
            >>> service.image_generation
            1
        """
        self.image_generation = generation

    def _document_signature(self) -> Tuple[Tuple[str, int, Tuple[int, ...]], ...]:
        """
        Summary:
            Fingerprint the live document's entries for the LLR-077.2 stamp.

            The per-entry tuple is ``(entry_type, address, encoded_bytes)`` in
            document order, so an added, removed, reordered, or in-place-edited
            entry all change it. Containment ``status`` is deliberately EXCLUDED
            — ``rows`` re-stamps it on every call, and it is an output of
            classification, not an input the check run consumed.

        Returns:
            Tuple[Tuple[str, int, Tuple[int, ...]], ...]: The ordered per-entry
            fingerprint; empty for an empty document.

        Data Flow:
            - Read ``self.document.entries``; ``encoded_bytes`` is already an
              immutable tuple (``ChangeEntry.__post_init__``), so the result is
              directly comparable.

        Dependencies:
            Used by:
                - run_checks (records the stamp) / rows (compares it)

        Example:
            >>> service = ChangeService()
            >>> service._document_signature()
            ()
        """
        return tuple(
            (entry.entry_type, entry.address, entry.encoded_bytes)
            for entry in self.document.entries
        )

    def _check_glyphs(self) -> list[str]:
        """
        Summary:
            Derive the per-entry check glyphs of the last run, in document
            order — but ONLY while that run's two-part provenance stamp still
            matches the live document and the live image (LLR-077.1/.2).

        Returns:
            list[str]: One glyph per RESULT record, positionally aligned to the
            document's entries. Empty when no run has happened or when either
            stamp part is stale — the caller then renders
            :data:`GLYPH_NO_RESULT` for every row (the honest degradation).

        Data Flow:
            - Refuse while :meth:`check_run_is_current` is ``False`` (no
              result, or the stamp no longer matches the live inputs).
            - Otherwise map each record's ``result`` token through
              ``_CHECK_RESULT_GLYPH``; an unrecognised token → ``◐``.

        Dependencies:
            Uses:
                - check_run_is_current / _CHECK_RESULT_GLYPH
            Used by:
                - rows

        Example:
            >>> ChangeService()._check_glyphs()
            []
        """
        result = self.last_check_result
        if not self.check_run_is_current():
            return []
        return [
            _CHECK_RESULT_GLYPH.get(
                str(getattr(record, "result", "")), GLYPH_UNCHECKABLE
            )
            for record in (getattr(result, "entries", []) or [])
        ]

    # ------------------------------------------------------------------
    # Display shaping (entries table + declaration faults)
    # ------------------------------------------------------------------

    def rows(
        self, ranges: Optional[Sequence[Tuple[int, int]]]
    ) -> list[ChangeEntryRow]:
        """
        Summary:
            Stamp image containment and render one :class:`ChangeEntryRow`
            per document entry for the entries table (LLR-003.1 columns;
            the LLR-002.8 per-entry fault marker).

        Args:
            ranges (Optional[Sequence[Tuple[int, int]]]): The loaded image's
                contiguous ranges; ``None`` marks every entry
                ``unvalidated-no-image``.

        Returns:
            list[ChangeEntryRow]: One row per entry in document order —
            kind, hex address, value-or-bytes preview, containment status
            (`` / fault``-suffixed when an ERROR finding names the entry's
            address), the last apply's linkage classification (``"-"``
            before any apply), and the last check run's per-entry
            ``check_glyph`` (batch-48 LLR-077.1).

        Data Flow:
            - ``classify_containment`` stamps each entry's status.
            - ERROR-severity issue addresses mark matching rows faulted.
            - Linkage text joins from ``last_summary`` per address range.
            - ``_check_glyphs`` supplies the per-entry verdict glyph, joined
              **BY DOCUMENT-ORDER INDEX** (LLR-077.1).

        Dependencies:
            Uses:
                - classify_containment / _check_glyphs
            Used by:
                - PatchEditorPanel.refresh_entries (via app.py)

        Note (LLR-077.1 — the join key is POSITIONAL, never the address):
            ``CheckRunEntry`` records are built "one per document entry in
            document order" (``changes/model.py:660-661``) and carry no id, so
            ``glyphs[i]`` describes ``entries[i]``. Address-matching would be
            wrong twice over: it re-derives a key the contract already fixes,
            and it collapses two entries that share a start address. The
            entries table is ``cursor_type="row"``, so the row index the user's
            cursor lands on IS this index — the chain is index-keyed end to end.

        Note (why ``glyphs`` may be SHORTER than ``entries``):
            A stale or refused run yields ``[]`` and every row falls back to
            ``·``. The ``check_runner`` seam is injectable, so a stub may also
            return fewer records than the document has entries; the bounds
            check keeps that a missing glyph rather than an ``IndexError``.
        """
        classify_containment(self.document, ranges)
        glyphs = self._check_glyphs()
        fault_addresses = {
            issue.address
            for issue in self.document.issues
            if issue.severity is ValidationSeverity.ERROR
            and issue.address is not None
        }
        linkage_by_start: Dict[int, str] = {}
        if self.last_summary is not None:
            for record in self.last_summary.entries:
                linkage_by_start[record.address_start] = record.linkage
        rendered: list[ChangeEntryRow] = []
        for index, entry in enumerate(self.document.entries):
            if entry.entry_type == ENTRY_KIND_STRING:
                base_value_text = (
                    entry.value
                    if isinstance(entry.value, str)
                    else f"{len(entry.encoded_bytes)} code(s)"
                )
            else:
                preview = " ".join(
                    f"{byte:02X}"
                    for byte in entry.encoded_bytes[:_ROW_BYTES_PREVIEW]
                )
                if len(entry.encoded_bytes) > _ROW_BYTES_PREVIEW:
                    preview += f" .. ({len(entry.encoded_bytes)} bytes)"
                base_value_text = preview
            funnel_default = entry.funnel_default_value()
            if entry.funnel_var is not None:
                if entry.funnel_unresolved:
                    value_text = f"${{{entry.funnel_var}}} (no default)"
                else:
                    value_text = f"${{{entry.funnel_var}}} = {base_value_text}"
            else:
                value_text = base_value_text
            status_text = entry.status.value
            if entry.address in fault_addresses:
                status_text += " / fault"
            rendered.append(
                ChangeEntryRow(
                    kind_text=entry.entry_type,
                    address_text=f"0x{entry.address:X}",
                    value_text=value_text,
                    status_text=status_text,
                    linkage_text=linkage_by_start.get(entry.address, "-"),
                    check_glyph=(
                        glyphs[index]
                        if index < len(glyphs)
                        else GLYPH_NO_RESULT
                    ),
                    # LLR-080.3: the card's span origin + "after" bytes, raw.
                    # Unresolved bare placeholders expose () instead of
                    # internal placeholder zeros (F-21).
                    address=entry.address,
                    encoded_bytes=(
                        () if entry.funnel_unresolved else entry.encoded_bytes
                    ),
                    symbol=entry.symbol,
                    funnel_var=entry.funnel_var,
                    funnel_mode=entry.funnel_mode,
                    funnel_default=funnel_default,
                    funnel_unresolved=entry.funnel_unresolved,
                )
            )
        return rendered

    def issue_lines(self) -> list[str]:
        """
        Summary:
            Render the document's current declaration faults as one display
            line per finding — the persistent fault listing the panel shows
            until a clean re-validate (LLR-002.8).

        Returns:
            list[str]: ``[CODE] severity: message`` lines in issue order;
            empty when the document is clean.

        Dependencies:
            Used by:
                - PatchEditorPanel.refresh_issues (via app.py)
        """
        return [
            f"[{issue.code}] {issue.severity.value}: {issue.message}"
            for issue in self.document.issues
        ]
