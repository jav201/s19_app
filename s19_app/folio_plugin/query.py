"""Design 1 multi-line query parser, regex safety gate, and notation guide.

This module owns Group A (``query``) of ``s19_app.folio_plugin`` using only the
Python standard library so it stays lightweight for headless Dossier previews
and interactive ``folio`` screens alike.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
import re._constants as _re_const
import re._parser as _re_parser
from typing import Any, Literal

QueryKind = Literal["txt", "glob", "re", "re!", "hex", "addr", "a2l"]

MAX_QUERY_TEXT_CHARS: int = 65536
MAX_QUERY_LINES: int = 200
MAX_REGEX_LEN: int = 256
MAX_REGEX_REPEAT: int = 64
MAX_REGEX_WIDE_SPAN: int = 16
MAX_REGEX_WIDE_REPEATS_PER_BRANCH: int = 1
MAX_REGEX_VAR_REPEATS_PER_BRANCH: int = 4
MAX_REGEX_CHOICE_PRODUCT: int = 512
MAX_REGEX_WIDE_CHOICE_PRODUCT: int = 4
MAX_GLOB_LEN: int = 128
MAX_GLOB_STARS: int = 8
MAX_GLOB_WILDCARD_SPAN: int = 64
MAX_HEX_PATTERN_BYTES: int = 128
MAX_LABEL_LEN: int = 64
MAX_ADDR_VALUE: int = 0xFFFFFFFF

__all__ = [
    "QueryKind",
    "MAX_QUERY_TEXT_CHARS",
    "MAX_QUERY_LINES",
    "MAX_REGEX_LEN",
    "MAX_REGEX_REPEAT",
    "MAX_REGEX_WIDE_SPAN",
    "MAX_REGEX_WIDE_REPEATS_PER_BRANCH",
    "MAX_REGEX_VAR_REPEATS_PER_BRANCH",
    "MAX_REGEX_CHOICE_PRODUCT",
    "MAX_REGEX_WIDE_CHOICE_PRODUCT",
    "MAX_GLOB_LEN",
    "MAX_GLOB_STARS",
    "MAX_GLOB_WILDCARD_SPAN",
    "MAX_HEX_PATTERN_BYTES",
    "MAX_LABEL_LEN",
    "MAX_ADDR_VALUE",
    "NotationHint",
    "ParsedQueryLine",
    "QuerySpec",
    "sanitize_query_label",
    "check_regex_safety",
    "parse_query_lines",
    "build_notation_guide",
    "inline_notation_strip",
]

# CWE-150 terminal escape and bidi sanitization patterns (linear, disjoint classes).
_OSC_SEQ_RE = re.compile(r"(?:\x1b\]|\x9d).*?(?:\x07|\x1b\\|\x9c|\Z)", re.DOTALL)
_STR_ESC_SEQ_RE = re.compile(
    r"(?:\x1b[PX\^_]|[\x90\x98\x9e\x9f]).*?(?:\x1b\\|\x9c|\Z)",
    re.DOTALL,
)
_CSI_SEQ_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_ESC_SEQ_RE = re.compile(r"\x1b[ -/]*[0-~]?")
_LINEBREAK_RE = re.compile(r"(?:\r\n|[\r\n\u0085\u2028\u2029])+")
_CTRL_BIDI_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)

# Design 1 line parsing patterns.
_CRLF_SPLIT_RE = re.compile(r"\r\n|\r|\n")
_PREFIX_RE = re.compile(
    r"^(txt|t|glob|g|re!|r!|re|r|hex|h|addr|a2l|a):",
    re.IGNORECASE,
)
_WS_HASH_RE = re.compile(r"[ \t]+#")
_WS_SPLIT_RE = re.compile(r"[ \t]+")
_MULTI_STAR_RE = re.compile(r"\*+")
_ADDR_RE = re.compile(r"\A(?:0[xX])?[0-9A-Fa-f]+(?:_[0-9A-Fa-f]+)*\Z")
_BRACE_QUANT_RE = re.compile(r"\{[0-9]+(?:,[0-9]*)?\}")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")

_REPEAT_OPCODES = frozenset(
    op
    for op in (
        _re_const.MAX_REPEAT,
        _re_const.MIN_REPEAT,
        getattr(_re_const, "POSSESSIVE_REPEAT", None),
    )
    if op is not None
)
_ATOMIC_GROUP_OPCODE = getattr(_re_const, "ATOMIC_GROUP", None)
_ERROR_MAX_LEN = 160

_PREFIX_TO_KIND: dict[str, QueryKind] = {
    "txt": "txt",
    "t": "txt",
    "glob": "glob",
    "g": "glob",
    "re": "re",
    "r": "re",
    "re!": "re!",
    "r!": "re!",
    "hex": "hex",
    "h": "hex",
    "addr": "addr",
    "a2l": "a2l",
    "a": "a2l",
}


@dataclass(frozen=True, slots=True)
class NotationHint:
    """Single row in the canonical Design 1 query notation guide."""

    kind: QueryKind | Literal["comment", "label"]
    syntax: str
    aliases: tuple[str, ...]
    example: str
    summary: str


@dataclass(frozen=True, slots=True)
class ParsedQueryLine:
    """Immutable parsed representation of one active Design 1 query line."""

    line_number: int
    raw_line: str
    kind: QueryKind | None
    pattern: str
    label: str
    case_sensitive: bool
    hex_bytes: tuple[int | None, ...] = ()
    address: int | None = None
    glob_segments: tuple[str, ...] = ()
    compiled_regex: re.Pattern[bytes] | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class QuerySpec:
    """Immutable result of parsing multi-line Design 1 query text."""

    lines: tuple[ParsedQueryLine, ...]
    warnings: tuple[str, ...]
    truncated: bool


_NOTATION_GUIDE: tuple[NotationHint, ...] = (
    NotationHint(
        kind="txt",
        syntax="<text> | txt:<text>",
        aliases=("t:", "txt:"),
        example="part_number # PN  |  t:HW #2",
        summary="Case-insensitive ASCII literal; explicit txt:/t: keeps '#' and prefixes.",
    ),
    NotationHint(
        kind="glob",
        syntax="g:<pattern>",
        aliases=("g:", "glob:"),
        example="g:PN6??5* # part",
        summary="Case-insensitive ASCII glob (? = 1 byte, * = 0..64 printable bytes).",
    ),
    NotationHint(
        kind="re",
        syntax="r:<regex>",
        aliases=("r:", "re:"),
        example="r:SW_[0-9]{4} # sw_ver",
        summary="Case-insensitive bounded ASCII regex checked against ReDoS.",
    ),
    NotationHint(
        kind="re!",
        syntax="r!:<regex>",
        aliases=("r!:", "re!:"),
        example="r!:PL/s # exact_case",
        summary="Case-sensitive bounded ASCII regex checked against ReDoS.",
    ),
    NotationHint(
        kind="hex",
        syntax="h:<bytes>",
        aliases=("h:", "hex:"),
        example="h:1A ?? 20 # header",
        summary="Hex byte sequence (<=128 B) with ?? single-byte wildcards.",
    ),
    NotationHint(
        kind="addr",
        syntax="0x<hex> | addr:<hex>",
        aliases=("0x", "0X", "addr:"),
        example="0x8008_0000 # cal",
        summary="Pin unsigned 32-bit hex address on heatmap and show nearby memory.",
    ),
    NotationHint(
        kind="a2l",
        syntax="a:<glob>",
        aliases=("a:", "a2l:"),
        example="a:Eng_* # engine",
        summary="Case-insensitive A2L symbol glob (* / ?) with raw and physical decode.",
    ),
    NotationHint(
        kind="comment",
        syntax="# <note>",
        aliases=("#",),
        example="# Calibration checklist",
        summary="Full-line comment; ignored while preserving 1-based line numbers.",
    ),
    NotationHint(
        kind="label",
        syntax="<rule> # <label>",
        aliases=("# label",),
        example="0x8008_0000 # cal_base",
        summary="Inline display label (first '#' for hex/addr/a2l, space+'#' for txt/glob/re).",
    ),
)

_INLINE_NOTATION_STRIP: str = (
    "txt / t: literal | g: glob | r: / r!: regex | "
    "h: / hex: bytes | 0x / addr: pin | a: / a2l: tag | # label | ? Guide"
)


def _is_printable_ascii(text: str) -> bool:
    """Return True when every character is printable ASCII (0x20..0x7E)."""
    return all(0x20 <= ord(ch) <= 0x7E for ch in text)


def _split_ws_hash(text: str) -> tuple[str, str]:
    """Split text at the first space/tab-preceded '#', returning (body, label)."""
    match = _WS_HASH_RE.search(text)
    if match is None:
        return text, ""
    return text[: match.start()], text[match.end() :]


def _split_first_hash(text: str) -> tuple[str, str]:
    """Split text at the first '#', returning (body, label)."""
    idx = text.find("#")
    if idx < 0:
        return text, ""
    return text[:idx], text[idx + 1 :]


def sanitize_query_label(raw: str, max_len: int = MAX_LABEL_LEN) -> str:
    """Summary:
        Strip terminal escape sequences, control characters, and Unicode bidi
        marks from untrusted text, collapse line breaks, and cap length.

    Args:
        raw: Untrusted label, diagnostic, preview, or file-derived string.
        max_len: Maximum returned character count, clamped to at least 0.

    Returns:
        Sanitized single-line string truncated to ``max(0, max_len)`` chars.

    Raises:
        None.

    Data Flow:
        raw -> strip 7/8-bit OSC/DCS/SOS/PM/APC -> strip CSI and incomplete CSI
        -> strip remaining ESC -> collapse line breaks to spaces -> strip C0/C1
        and Unicode bidi marks -> strip outer whitespace -> slice to max_len.

    Dependencies:
        Uses: ``re``, ``MAX_LABEL_LEN``.
        Used by: ``check_regex_safety``, ``parse_query_lines``, ``engine``.

    Example:
        >>> sanitize_query_label("SW\\x1b]52;c;YQ==\\x07\\x1b[31m\\u202e PN", max_len=64)
        'SW PN'
    """
    limit = max(0, max_len)
    if limit == 0:
        return ""
    text = raw if isinstance(raw, str) else str(raw)
    if not text:
        return ""
    cleaned = _OSC_SEQ_RE.sub("", text)
    cleaned = _STR_ESC_SEQ_RE.sub("", cleaned)
    cleaned = _CSI_SEQ_RE.sub("", cleaned)
    cleaned = _ESC_SEQ_RE.sub("", cleaned)
    cleaned = _LINEBREAK_RE.sub(" ", cleaned)
    cleaned = _CTRL_BIDI_RE.sub("", cleaned)
    return cleaned.strip()[:limit]


def _check_regex_repeat(
    av: Any,
    repeat_depth: int,
) -> tuple[str | None, int, int, int]:
    """Validate one repeat node and return ``(error, wide_delta, var_delta, choice_factor)``."""
    if repeat_depth >= 1:
        return "nested regex quantifiers are not allowed", 0, 0, 1
    min_count, max_count, inner = av
    if min_count > MAX_REGEX_REPEAT:
        return f"regex repeat count exceeds {MAX_REGEX_REPEAT}", 0, 0, 1
    is_unbounded = max_count == _re_const.MAXREPEAT
    if not is_unbounded and max_count > MAX_REGEX_REPEAT:
        return f"regex repeat count exceeds {MAX_REGEX_REPEAT}", 0, 0, 1
    err, _, _, _ = _walk_regex_subpattern(inner, repeat_depth + 1)
    if err is not None:
        return err, 0, 0, 1
    var_delta = 1 if max_count != min_count else 0
    is_wide = is_unbounded or (max_count - min_count) > MAX_REGEX_WIDE_SPAN
    wide_delta = 1 if is_wide else 0
    if is_wide or max_count == min_count:
        choice_factor = 1
    else:
        choice_factor = (max_count - min_count) + 1
    return None, wide_delta, var_delta, choice_factor


def _walk_regex_subpattern(
    subpattern: Any,
    repeat_depth: int,
) -> tuple[str | None, int, int, int]:
    """Walk a parsed regex AST sequence enforcing safety and choice-product bounds.

    Summary:
        Recursively traverse one sequential AST subpattern to reject backrefs,
        lookarounds, nested quantifiers, quantified alternations, excessive
        variable choices, and superlinear choice products.

    Args:
        subpattern: Parsed ``re._parser.SubPattern`` node sequence.
        repeat_depth: Current nesting depth inside quantifiers.

    Returns:
        Tuple ``(error, wide_count, var_count, choice_product)``.

    Raises:
        RecursionError: Propagated to caller if pattern nesting exceeds stack.

    Data Flow:
        subpattern -> per-opcode checks -> accumulate wide_count, var_count,
        and choice_product -> enforce branch limits -> tuple result.

    Dependencies:
        Uses: ``_check_regex_repeat``, ``_walk_regex_branches``, ``_re_const``.
        Used by: ``check_regex_safety``, ``_check_regex_repeat``, ``_walk_regex_branches``.

    Example:
        >>> # Internal helper invoked by check_regex_safety.
        >>> True
        True
    """
    wide_count = 0
    var_count = 0
    choice_product = 1

    for op, av in subpattern:
        if op == _re_const.GROUPREF:
            return "regex backreferences are not allowed", 0, 0, 1
        if op == _re_const.GROUPREF_EXISTS:
            return "regex conditional groups are not allowed", 0, 0, 1
        if op in (_re_const.ASSERT, _re_const.ASSERT_NOT):
            return "regex lookarounds are not allowed", 0, 0, 1

        if op in _REPEAT_OPCODES:
            err, w_delta, v_delta, c_factor = _check_regex_repeat(av, repeat_depth)
        elif op == _re_const.SUBPATTERN:
            err, w_delta, v_delta, c_factor = _walk_regex_subpattern(av[3], repeat_depth)
        elif _ATOMIC_GROUP_OPCODE is not None and op == _ATOMIC_GROUP_OPCODE:
            err, w_delta, v_delta, c_factor = _walk_regex_subpattern(av, repeat_depth)
        elif op == _re_const.BRANCH:
            if repeat_depth >= 1:
                return "quantified alternation is not allowed in regex", 0, 0, 1
            arms = av[1]
            err, w_delta, b_var, b_prod = _walk_regex_branches(arms, repeat_depth)
            v_delta = 1 + b_var
            c_factor = max(1, len(arms)) * b_prod
        else:
            continue

        if err is not None:
            return err, 0, 0, 1
        wide_count += w_delta
        var_count += v_delta
        choice_product *= c_factor

        if wide_count > MAX_REGEX_WIDE_REPEATS_PER_BRANCH:
            return (
                f"regex exceeds {MAX_REGEX_WIDE_REPEATS_PER_BRANCH} "
                "wide quantifier per branch",
                0,
                0,
                1,
            )
        if var_count > MAX_REGEX_VAR_REPEATS_PER_BRANCH:
            return (
                f"regex exceeds {MAX_REGEX_VAR_REPEATS_PER_BRANCH} "
                "variable choices per branch",
                0,
                0,
                1,
            )
        if wide_count >= 1 and choice_product > MAX_REGEX_WIDE_CHOICE_PRODUCT:
            return (
                "regex combines wide quantifier with excessive branching "
                f"(>{MAX_REGEX_WIDE_CHOICE_PRODUCT})",
                0,
                0,
                1,
            )
        if choice_product > MAX_REGEX_CHOICE_PRODUCT:
            return (
                f"regex choice product exceeds {MAX_REGEX_CHOICE_PRODUCT}",
                0,
                0,
                1,
            )

    return None, wide_count, var_count, choice_product


def _walk_regex_branches(
    branches: Any,
    repeat_depth: int,
) -> tuple[str | None, int, int, int]:
    """Walk all branches of an alternation and return worst-case counts."""
    max_wide = 0
    max_var = 0
    max_prod = 1
    for branch in branches:
        err, b_wide, b_var, b_prod = _walk_regex_subpattern(branch, repeat_depth)
        if err is not None:
            return err, 0, 0, 1
        if b_wide > max_wide:
            max_wide = b_wide
        if b_var > max_var:
            max_var = b_var
        if b_prod > max_prod:
            max_prod = b_prod
    return None, max_wide, max_var, max_prod


def _has_quantified_alternation(pattern: str) -> bool:
    """Return True when any parenthesized group holding '|' is quantified.

    Catches single-character alternations such as ``(a|b)+`` or ``(x|y)?`` that
    CPython's ``re._parser`` optimizes into ``IN`` instead of ``BRANCH``, while
    ignoring ``(?#...)`` comment groups and non-quantifier literal braces.
    """
    in_class = False
    escaped = False
    group_has_pipe: list[bool] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            if i + 1 < n and pattern[i + 1] == "^":
                i += 1
            if i + 1 < n and pattern[i + 1] == "]":
                i += 1
            i += 1
            continue
        if ch == "(":
            # Skip inline comment groups (?#...) completely without tracking '|'.
            if pattern[i : i + 3] == "(?#":
                i += 3
                while i < n:
                    if pattern[i] == "\\":
                        i += 2
                        continue
                    if pattern[i] == ")":
                        i += 1
                        break
                    i += 1
                continue
            group_has_pipe.append(False)
            i += 1
            continue
        if ch == "|" and group_has_pipe:
            group_has_pipe[-1] = True
            i += 1
            continue
        if ch == ")" and group_has_pipe:
            had_pipe = group_has_pipe.pop()
            if had_pipe and i + 1 < n:
                nxt = pattern[i + 1]
                if nxt in "*+?" or (
                    nxt == "{" and _BRACE_QUANT_RE.match(pattern, i + 1) is not None
                ):
                    return True
            if had_pipe and group_has_pipe:
                group_has_pipe[-1] = True
            i += 1
            continue
        i += 1
    return False


def check_regex_safety(pattern: str) -> str | None:
    """Summary:
        Validate a printable-ASCII regex pattern via ``re._parser.parse`` to
        block ReDoS and unsupported constructs before compilation.

    Args:
        pattern: Candidate regex pattern string.

    Returns:
        ``None`` when the pattern passes all safety checks, or a sanitized
        error reason string when rejected.

    Raises:
        None.

    Data Flow:
        pattern -> type/length/printable-ASCII checks -> ``re._parser.parse``
        on ASCII bytes -> verbose-flag check -> AST walk enforcing repeat
        depth, repeat cap, branch choice-product limits, and forbidden opcodes
        -> quantified-alternation check -> ``None`` or sanitized reason.

    Dependencies:
        Uses: ``re``, ``re._constants``, ``re._parser``,
        ``sanitize_query_label``, ``_walk_regex_subpattern``,
        ``_has_quantified_alternation``.
        Used by: ``parse_query_lines``.

    Example:
        >>> check_regex_safety("PN[0-9]{4}") is None
        True
        >>> check_regex_safety("(a+)+") is not None
        True
    """
    if not isinstance(pattern, str) or not pattern:
        return "empty regex pattern"
    if len(pattern) > MAX_REGEX_LEN:
        return f"regex exceeds {MAX_REGEX_LEN} characters"
    if not _is_printable_ascii(pattern):
        return "regex must contain only printable ASCII characters"

    try:
        parsed = _re_parser.parse(pattern.encode("ascii"))
    except (re.error, ValueError, OverflowError, RecursionError) as exc:
        return sanitize_query_label(
            f"invalid regex syntax: {exc}",
            max_len=_ERROR_MAX_LEN,
        )

    if getattr(parsed.state, "flags", 0) & re.VERBOSE:
        return "verbose (?x) regex mode is not allowed"

    try:
        err, _, _, _ = _walk_regex_subpattern(parsed, 0)
    except RecursionError:
        return "regex nesting depth is too high"

    if err is not None:
        return sanitize_query_label(err, max_len=_ERROR_MAX_LEN)
    if _has_quantified_alternation(pattern):
        return "quantified alternation is not allowed in regex"
    return None


def _error_line(
    line_number: int,
    raw_line: str,
    kind: QueryKind | None,
    pattern: str,
    label: str,
    reason: str,
) -> ParsedQueryLine:
    """Build a sanitized syntax-error ``ParsedQueryLine``."""
    return ParsedQueryLine(
        line_number=line_number,
        raw_line=sanitize_query_label(raw_line, max_len=MAX_REGEX_LEN),
        kind=kind,
        pattern=sanitize_query_label(pattern, max_len=MAX_REGEX_LEN),
        label=sanitize_query_label(label, max_len=MAX_LABEL_LEN),
        case_sensitive=(kind == "re!"),
        error=sanitize_query_label(reason, max_len=_ERROR_MAX_LEN),
    )


def _parse_txt_rule(
    line_number: int,
    raw_line: str,
    body: str,
    *,
    explicit_prefix: bool,
) -> ParsedQueryLine:
    """Parse an explicit ``txt:``/``t:`` or plain ASCII ``txt`` rule."""
    if explicit_prefix:
        pattern_part = body
        label = ""
    else:
        pattern_part, label_part = _split_ws_hash(body)
        label = sanitize_query_label(label_part, max_len=MAX_LABEL_LEN)

    pattern = pattern_part.strip(" \t")
    if not pattern:
        return _error_line(line_number, raw_line, "txt", "", label, "empty txt pattern")
    if not _is_printable_ascii(pattern):
        return _error_line(
            line_number,
            raw_line,
            "txt",
            sanitize_query_label(pattern, max_len=MAX_REGEX_LEN),
            label,
            "txt pattern must contain only printable ASCII characters",
        )
    return ParsedQueryLine(
        line_number=line_number,
        raw_line=sanitize_query_label(raw_line, max_len=MAX_REGEX_LEN),
        kind="txt",
        pattern=pattern,
        label=label,
        case_sensitive=False,
    )


def _parse_glob_rule(
    line_number: int,
    raw_line: str,
    body: str,
) -> ParsedQueryLine:
    """Parse and validate a ``glob:``/``g:`` rule into linear ``glob_segments``."""
    pattern_part, label_part = _split_ws_hash(body)
    label = sanitize_query_label(label_part, max_len=MAX_LABEL_LEN)
    raw_pattern = pattern_part.strip(" \t")

    if not raw_pattern:
        return _error_line(
            line_number, raw_line, "glob", "", label, "empty glob pattern"
        )
    if not _is_printable_ascii(raw_pattern):
        return _error_line(
            line_number,
            raw_line,
            "glob",
            raw_pattern,
            label,
            "glob pattern must contain only printable ASCII characters",
        )
    if len(raw_pattern) > MAX_GLOB_LEN:
        return _error_line(
            line_number,
            raw_line,
            "glob",
            raw_pattern,
            label,
            f"glob pattern exceeds {MAX_GLOB_LEN} characters",
        )

    collapsed = _MULTI_STAR_RE.sub("*", raw_pattern)
    if collapsed == "*":
        return _error_line(
            line_number,
            raw_line,
            "glob",
            collapsed,
            label,
            "glob pattern cannot consist only of '*' wildcards",
        )
    if collapsed.count("*") > MAX_GLOB_STARS:
        return _error_line(
            line_number,
            raw_line,
            "glob",
            collapsed,
            label,
            f"glob pattern exceeds {MAX_GLOB_STARS} '*' wildcards",
        )

    return ParsedQueryLine(
        line_number=line_number,
        raw_line=sanitize_query_label(raw_line, max_len=MAX_REGEX_LEN),
        kind="glob",
        pattern=collapsed,
        label=label,
        case_sensitive=False,
        glob_segments=tuple(collapsed.split("*")),
        compiled_regex=None,
    )


def _parse_regex_rule(
    line_number: int,
    raw_line: str,
    body: str,
    kind: Literal["re", "re!"],
) -> ParsedQueryLine:
    """Parse, safety-check, and compile a ``re:``/``r:``/``re!:``/``r!:`` rule."""
    pattern_part, label_part = _split_ws_hash(body)
    label = sanitize_query_label(label_part, max_len=MAX_LABEL_LEN)
    pattern = pattern_part.strip(" \t")

    if not pattern:
        return _error_line(
            line_number, raw_line, kind, "", label, "empty regex pattern"
        )

    safety_err = check_regex_safety(pattern)
    if safety_err is not None:
        return _error_line(line_number, raw_line, kind, pattern, label, safety_err)

    case_sensitive = kind == "re!"
    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        compiled = re.compile(pattern.encode("ascii"), flags)
    except (re.error, ValueError, OverflowError) as exc:
        return _error_line(
            line_number,
            raw_line,
            kind,
            pattern,
            label,
            f"invalid regex syntax: {exc}",
        )

    return ParsedQueryLine(
        line_number=line_number,
        raw_line=sanitize_query_label(raw_line, max_len=MAX_REGEX_LEN),
        kind=kind,
        pattern=pattern,
        label=label,
        case_sensitive=case_sensitive,
        compiled_regex=compiled,
    )


def _decode_hex_token(tok: str, decoded: list[int | None]) -> str | None:
    """Decode one whitespace-delimited hex token into ``decoded`` or return error."""
    if len(tok) % 2 != 0:
        return f"hex token '{tok}' has odd length"
    for idx in range(0, len(tok), 2):
        pair = tok[idx : idx + 2]
        if pair == "??":
            decoded.append(None)
        elif pair[0] in _HEX_CHARS and pair[1] in _HEX_CHARS:
            decoded.append(int(pair, 16))
        elif "?" in pair:
            return f"mixed wildcard nibble '{pair}' is not allowed"
        else:
            return f"invalid hex byte '{pair}'"
        if len(decoded) > MAX_HEX_PATTERN_BYTES:
            return f"hex pattern exceeds {MAX_HEX_PATTERN_BYTES} bytes"
    return None


def _parse_hex_rule(
    line_number: int,
    raw_line: str,
    body: str,
) -> ParsedQueryLine:
    """Parse a ``hex:``/``h:`` rule with even-length tokens and ``??`` wildcards."""
    pattern_part, label_part = _split_first_hash(body)
    label = sanitize_query_label(label_part, max_len=MAX_LABEL_LEN)
    raw_hex = pattern_part.strip(" \t")

    if not raw_hex:
        return _error_line(line_number, raw_line, "hex", "", label, "empty hex pattern")

    decoded: list[int | None] = []
    for tok in (t for t in _WS_SPLIT_RE.split(raw_hex) if t):
        err = _decode_hex_token(tok, decoded)
        if err is not None:
            return _error_line(line_number, raw_line, "hex", raw_hex, label, err)

    if not decoded:
        return _error_line(line_number, raw_line, "hex", "", label, "empty hex pattern")
    if all(byte is None for byte in decoded):
        return _error_line(
            line_number,
            raw_line,
            "hex",
            raw_hex,
            label,
            "hex pattern cannot contain only wildcards",
        )

    normalized = " ".join("??" if b is None else f"{b:02X}" for b in decoded)
    return ParsedQueryLine(
        line_number=line_number,
        raw_line=sanitize_query_label(raw_line, max_len=MAX_REGEX_LEN),
        kind="hex",
        pattern=normalized,
        label=label,
        case_sensitive=False,
        hex_bytes=tuple(decoded),
    )


def _parse_addr_rule(
    line_number: int,
    raw_line: str,
    body: str,
) -> ParsedQueryLine:
    """Parse an ``addr:``/``0x``/``0X`` strict unsigned 32-bit hex address rule."""
    pattern_part, label_part = _split_first_hash(body)
    label = sanitize_query_label(label_part, max_len=MAX_LABEL_LEN)
    raw_addr = pattern_part.strip(" \t")

    if not raw_addr:
        return _error_line(line_number, raw_line, "addr", "", label, "empty address")
    if _ADDR_RE.match(raw_addr) is None:
        return _error_line(
            line_number,
            raw_line,
            "addr",
            raw_addr,
            label,
            f"invalid hex address '{raw_addr}'",
        )

    value = int(raw_addr.replace("_", ""), 16)
    if value > MAX_ADDR_VALUE:
        return _error_line(
            line_number,
            raw_line,
            "addr",
            raw_addr,
            label,
            "address exceeds 32-bit maximum 0xFFFFFFFF",
        )

    return ParsedQueryLine(
        line_number=line_number,
        raw_line=sanitize_query_label(raw_line, max_len=MAX_REGEX_LEN),
        kind="addr",
        pattern=f"0x{value:08X}",
        label=label,
        case_sensitive=False,
        address=value,
    )


def _parse_a2l_rule(
    line_number: int,
    raw_line: str,
    body: str,
) -> ParsedQueryLine:
    """Parse an ``a2l:``/``a:`` case-insensitive A2L symbol glob rule."""
    pattern_part, label_part = _split_first_hash(body)
    label = sanitize_query_label(label_part, max_len=MAX_LABEL_LEN)
    pattern = pattern_part.strip(" \t")

    if not pattern:
        return _error_line(line_number, raw_line, "a2l", "", label, "empty a2l pattern")
    if not _is_printable_ascii(pattern):
        return _error_line(
            line_number,
            raw_line,
            "a2l",
            pattern,
            label,
            "a2l pattern must contain only printable ASCII characters",
        )

    return ParsedQueryLine(
        line_number=line_number,
        raw_line=sanitize_query_label(raw_line, max_len=MAX_REGEX_LEN),
        kind="a2l",
        pattern=pattern,
        label=label,
        case_sensitive=False,
    )


def _parse_single_line(line_number: int, raw_line: str) -> ParsedQueryLine:
    """Dispatch one non-empty, non-comment query line to its kind parser."""
    content = raw_line.lstrip(" \t")
    prefix_match = _PREFIX_RE.match(content)
    if prefix_match is not None:
        kind = _PREFIX_TO_KIND[prefix_match.group(1).lower()]
        rest = content[prefix_match.end() :]
        if kind == "txt":
            return _parse_txt_rule(line_number, raw_line, rest, explicit_prefix=True)
        if kind == "glob":
            return _parse_glob_rule(line_number, raw_line, rest)
        if kind in ("re", "re!"):
            return _parse_regex_rule(line_number, raw_line, rest, kind)
        if kind == "hex":
            return _parse_hex_rule(line_number, raw_line, rest)
        if kind == "addr":
            return _parse_addr_rule(line_number, raw_line, rest)
        return _parse_a2l_rule(line_number, raw_line, rest)

    if content.startswith(("0x", "0X")):
        return _parse_addr_rule(line_number, raw_line, content)

    return _parse_txt_rule(line_number, raw_line, content, explicit_prefix=False)


def parse_query_lines(text: str) -> QuerySpec:
    """Summary:
        Parse multi-line Design 1 query text into an immutable ``QuerySpec``
        with per-line validation and text/line truncation caps.

    Args:
        text: Raw multi-line Design 1 query checklist text.

    Returns:
        ``QuerySpec`` containing ordered ``ParsedQueryLine`` entries (both valid
        and syntax-error lines), truncation warnings, and ``truncated`` flag.

    Raises:
        None.

    Data Flow:
        text -> enforce ``MAX_QUERY_TEXT_CHARS`` -> split strictly on CR/LF ->
        skip blank and ``#`` comment lines preserving 1-based line numbers ->
        enforce ``MAX_QUERY_LINES`` -> dispatch each line by Design 1 prefix ->
        ``QuerySpec``.

    Dependencies:
        Uses: ``check_regex_safety``, ``sanitize_query_label``,
        ``_parse_single_line``.
        Used by: ``engine.run_query_list``, ``dossier``, ``screen``.

    Example:
        >>> spec = parse_query_lines("# note\\npart_number # PN\\n0x8008_0000")
        >>> len(spec.lines), spec.lines[0].line_number, spec.lines[1].address
        (2, 2, 2148007936)
    """
    raw_text = text if isinstance(text, str) else str(text)
    warnings: list[str] = []
    truncated = False

    if len(raw_text) > MAX_QUERY_TEXT_CHARS:
        raw_text = raw_text[:MAX_QUERY_TEXT_CHARS]
        truncated = True
        warnings.append(
            f"Query text exceeded {MAX_QUERY_TEXT_CHARS} characters and was truncated."
        )

    parsed_lines: list[ParsedQueryLine] = []
    for line_number, raw_line in enumerate(_CRLF_SPLIT_RE.split(raw_text), start=1):
        lead = raw_line.lstrip(" \t")
        if not lead or lead.startswith("#"):
            continue
        if len(parsed_lines) >= MAX_QUERY_LINES:
            truncated = True
            warnings.append(
                f"Query exceeded {MAX_QUERY_LINES} active lines and was truncated."
            )
            break
        parsed_lines.append(_parse_single_line(line_number, raw_line))

    return QuerySpec(
        lines=tuple(parsed_lines),
        warnings=tuple(warnings),
        truncated=truncated,
    )


def build_notation_guide() -> tuple[NotationHint, ...]:
    """Summary:
        Return the canonical ordered tuple of Design 1 query notation hints.

    Args:
        None.

    Returns:
        Immutable tuple of ``NotationHint`` rows covering ``txt``, ``glob``,
        ``re``, ``re!``, ``hex``, ``addr``, ``a2l``, ``comment``, and ``label``.

    Raises:
        None.

    Data Flow:
        Returns the prebuilt immutable ``_NOTATION_GUIDE`` tuple.

    Dependencies:
        Uses: ``NotationHint``, ``_NOTATION_GUIDE``.
        Used by: ``screen``, ``widgets``.

    Example:
        >>> [h.kind for h in build_notation_guide()]
        ['txt', 'glob', 're', 're!', 'hex', 'addr', 'a2l', 'comment', 'label']
    """
    return _NOTATION_GUIDE


def inline_notation_strip() -> str:
    """Summary:
        Return the compact single-row Design 1 inline notation cheat strip.

    Args:
        None.

    Returns:
        Single-line string summarizing all seven Design 1 query forms, inline
        ``# label`` syntax, and ``? Guide``.

    Raises:
        None.

    Data Flow:
        Returns the prebuilt ``_INLINE_NOTATION_STRIP`` constant.

    Dependencies:
        Uses: ``_INLINE_NOTATION_STRIP``.
        Used by: ``screen``, ``widgets``.

    Example:
        >>> "\\n" not in inline_notation_strip()
        True
    """
    return _INLINE_NOTATION_STRIP
