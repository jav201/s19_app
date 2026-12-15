"""Blind unit test suite for `s19_app.folio_plugin.query` (R-FPLG-001..R-FPLG-015).

Covers Design 1 multi-line query parsing, prefix dispatch, glob and bounded regex
validation, hex byte wildcard decoding, strict 32-bit hex addresses, A2L glob
rules, error isolation, input caps, hostile-string sanitization, and notation
guide / inline cheat strip contracts.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Any

import pytest


def _q() -> Any:
    """Import `s19_app.folio_plugin.query` lazily per test invocation."""
    import s19_app.folio_plugin.query as query_mod

    return query_mod


# ---------------------------------------------------------------------------
# R-FPLG-001: Strict CR/LF splitting, blank/comment skipping, 1-based line numbers
# ---------------------------------------------------------------------------


def test_r_fplg_001_splits_strictly_on_crlf_cr_lf() -> None:
    """R-FPLG-001/1: Split strictly on CRLF, CR, and LF preserving 1-based line numbers."""
    q = _q()
    spec = q.parse_query_lines("alpha\r\nbeta\rgamma\ndelta")

    assert spec.truncated is False
    assert spec.warnings == ()
    assert [(ln.line_number, ln.kind, ln.pattern, ln.error) for ln in spec.lines] == [
        (1, "txt", "alpha", None),
        (2, "txt", "beta", None),
        (3, "txt", "gamma", None),
        (4, "txt", "delta", None),
    ]


def test_r_fplg_001_skips_blanks_and_comments_preserving_line_numbers() -> None:
    """R-FPLG-001/2: Skip blank lines and `#` comments while keeping source line numbers."""
    q = _q()
    raw = "\n".join(
        [
            "# top-level comment",
            "",
            "   \t   ",
            "   # indented comment",
            "BOOT_VER",
            "# mid comment",
            "",
            "0x8000",
        ]
    )
    spec = q.parse_query_lines(raw)

    assert len(spec.lines) == 2
    assert spec.lines[0].line_number == 5
    assert spec.lines[0].kind == "txt"
    assert spec.lines[0].pattern == "BOOT_VER"
    assert spec.lines[0].error is None

    assert spec.lines[1].line_number == 8
    assert spec.lines[1].kind == "addr"
    assert spec.lines[1].address == 0x8000
    assert spec.lines[1].error is None


def test_r_fplg_001_does_not_split_on_vertical_tab_or_unicode_line_breaks() -> None:
    """R-FPLG-001/3: Never split on vertical tab, form feed, NEL, LS, or PS."""
    q = _q()

    # Non-CR/LF break characters inside a `#` comment must stay on line 1.
    comment_text = "# comment\x0bnot_a_rule\x0cstill_comment\x85nel\u2028ls\u2029ps\n0x3000"
    spec_comment = q.parse_query_lines(comment_text)
    assert len(spec_comment.lines) == 1
    assert spec_comment.lines[0].line_number == 2
    assert spec_comment.lines[0].kind == "addr"
    assert spec_comment.lines[0].address == 0x3000
    assert spec_comment.lines[0].error is None

    # Non-CR/LF break characters inside an inline label must stay on line 1.
    label_text = "0x1000 # first\x0bsecond\x0cthird\x85fourth\u2028fifth\u2029sixth\n0x2000"
    spec_label = q.parse_query_lines(label_text)
    assert len(spec_label.lines) == 2
    assert [(ln.line_number, ln.address, ln.error) for ln in spec_label.lines] == [
        (1, 0x1000, None),
        (2, 0x2000, None),
    ]


def test_r_fplg_001_empty_or_comments_only_returns_empty_frozen_spec() -> None:
    """R-FPLG-001/4: Empty or comment-only text yields an empty frozen QuerySpec."""
    q = _q()
    for raw in ("", "   \n\r\n\t\r", "# only comment\n   # another\n"):
        spec = q.parse_query_lines(raw)
        assert spec.lines == ()
        assert spec.warnings == ()
        assert spec.truncated is False
        with pytest.raises((dataclasses.FrozenInstanceError, AttributeError)):
            spec.truncated = True  # type: ignore[misc]


def test_r_fplg_001_mixed_all_seven_kinds_preserves_line_numbers() -> None:
    """R-FPLG-001/5: Mixed checklist with comment and all seven Design 1 kinds parses cleanly."""
    q = _q()
    checklist = "\n".join(
        [
            "# checklist header",
            "part_number # PN",
            "t:A #1",
            "g:PN6??5**",
            "r:VER_[0-9]{2}",
            "r!:PL/s",
            "h:1A ?? 20",
            "0x8008_0000 # cal",
            "a:Eng_*",
        ]
    )
    spec = q.parse_query_lines(checklist)

    assert spec.truncated is False
    assert spec.warnings == ()
    assert len(spec.lines) == 8
    assert all(ln.error is None for ln in spec.lines)
    assert [(ln.line_number, ln.kind) for ln in spec.lines] == [
        (2, "txt"),
        (3, "txt"),
        (4, "glob"),
        (5, "re"),
        (6, "re!"),
        (7, "hex"),
        (8, "addr"),
        (9, "a2l"),
    ]
    assert spec.lines[0].pattern == "part_number"
    assert spec.lines[0].label == "PN"
    assert spec.lines[1].pattern == "A #1"
    assert spec.lines[1].label == ""
    assert spec.lines[2].pattern == "PN6??5*"
    assert spec.lines[2].compiled_regex is None
    assert spec.lines[3].case_sensitive is False
    assert spec.lines[4].case_sensitive is True
    assert spec.lines[5].hex_bytes == (0x1A, None, 0x20)
    assert spec.lines[6].address == 0x80080000
    assert spec.lines[6].label == "cal"
    assert spec.lines[7].pattern == "Eng_*"

    # ParsedQueryLine must also be frozen.
    with pytest.raises((dataclasses.FrozenInstanceError, AttributeError)):
        spec.lines[0].label = "mutated"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# R-FPLG-002: Plain ASCII default txt rules and whitespace-preceded `#` labels
# ---------------------------------------------------------------------------


def test_r_fplg_002_plain_ascii_emits_case_insensitive_txt_rule() -> None:
    """R-FPLG-002/1: Unprefixed plain ASCII emits a case-insensitive txt rule."""
    q = _q()
    spec = q.parse_query_lines("  BOOT_VER_2026  ")

    assert len(spec.lines) == 1
    ln = spec.lines[0]
    assert ln.kind == "txt"
    assert ln.pattern == "BOOT_VER_2026"
    assert ln.label == ""
    assert ln.case_sensitive is False
    assert ln.hex_bytes == ()
    assert ln.address is None
    assert ln.glob_segments == ()
    assert ln.compiled_regex is None
    assert ln.error is None


def test_r_fplg_002_plain_ascii_splits_whitespace_preceded_hash_label() -> None:
    """R-FPLG-002/2: Space- or tab-preceded `#` splits optional inline label on plain ASCII."""
    q = _q()
    spec = q.parse_query_lines(
        "part_number # PN\nboot_ver\t# Firmware Version\ncal_id #"
    )

    assert len(spec.lines) == 3
    assert [(ln.kind, ln.pattern, ln.label, ln.case_sensitive, ln.error) for ln in spec.lines] == [
        ("txt", "part_number", "PN", False, None),
        ("txt", "boot_ver", "Firmware Version", False, None),
        ("txt", "cal_id", "", False, None),
    ]


def test_r_fplg_002_plain_ascii_preserves_non_whitespace_hash() -> None:
    """R-FPLG-002/3: `#` without preceding whitespace remains part of a plain ASCII pattern."""
    q = _q()
    spec = q.parse_query_lines("REV#1\nA#B # tag")

    assert len(spec.lines) == 2
    assert spec.lines[0].kind == "txt"
    assert spec.lines[0].pattern == "REV#1"
    assert spec.lines[0].label == ""
    assert spec.lines[0].error is None

    assert spec.lines[1].kind == "txt"
    assert spec.lines[1].pattern == "A#B"
    assert spec.lines[1].label == "tag"
    assert spec.lines[1].error is None


def test_r_fplg_002_unknown_colon_prefix_falls_back_to_plain_txt() -> None:
    """R-FPLG-002/4: Non-reserved colon prefixes fall back to case-insensitive plain txt."""
    q = _q()
    spec = q.parse_query_lines("SW:1.0.2\nCAN:0x123 # arb id")

    assert len(spec.lines) == 2
    assert spec.lines[0].kind == "txt"
    assert spec.lines[0].pattern == "SW:1.0.2"
    assert spec.lines[0].label == ""
    assert spec.lines[0].case_sensitive is False
    assert spec.lines[0].error is None

    assert spec.lines[1].kind == "txt"
    assert spec.lines[1].pattern == "CAN:0x123"
    assert spec.lines[1].label == "arb id"
    assert spec.lines[1].case_sensitive is False
    assert spec.lines[1].error is None


# ---------------------------------------------------------------------------
# R-FPLG-003: Explicit txt: / t: preserves `#` and reserved prefix text
# ---------------------------------------------------------------------------


def test_r_fplg_003_explicit_txt_preserves_inline_hash_literally() -> None:
    """R-FPLG-003/1: Explicit `t:` and `txt:` preserve whitespace-preceded `#` literally."""
    q = _q()
    spec = q.parse_query_lines("t:A #1\ntxt:REV #2 # trailing")

    assert len(spec.lines) == 2
    assert spec.lines[0].kind == "txt"
    assert spec.lines[0].pattern == "A #1"
    assert spec.lines[0].label == ""
    assert spec.lines[0].case_sensitive is False
    assert spec.lines[0].error is None

    assert spec.lines[1].kind == "txt"
    assert spec.lines[1].pattern == "REV #2 # trailing"
    assert spec.lines[1].label == ""
    assert spec.lines[1].case_sensitive is False
    assert spec.lines[1].error is None


def test_r_fplg_003_explicit_txt_preserves_reserved_prefix_and_0x_text() -> None:
    """R-FPLG-003/2: Explicit `txt:` / `t:` keeps reserved prefixes and `0x` text as literal txt."""
    q = _q()
    spec = q.parse_query_lines("txt:0x8000\nt:hex:DE AD\nt:#not_a_comment")

    assert len(spec.lines) == 3
    for ln, expected in zip(spec.lines, ("0x8000", "hex:DE AD", "#not_a_comment"), strict=True):
        assert ln.kind == "txt"
        assert ln.pattern == expected
        assert ln.label == ""
        assert ln.address is None
        assert ln.hex_bytes == ()
        assert ln.compiled_regex is None
        assert ln.error is None


def test_r_fplg_003_explicit_txt_prefix_is_case_insensitive() -> None:
    """R-FPLG-003/3: `TXT:`, `Txt:`, and `T:` prefixes behave identically to lowercase."""
    q = _q()
    spec = q.parse_query_lines("TXT:Hello # world\nT:0x1234\nTxt:g:foo")

    assert len(spec.lines) == 3
    assert [(ln.kind, ln.pattern, ln.label, ln.case_sensitive, ln.error) for ln in spec.lines] == [
        ("txt", "Hello # world", "", False, None),
        ("txt", "0x1234", "", False, None),
        ("txt", "g:foo", "", False, None),
    ]


# ---------------------------------------------------------------------------
# R-FPLG-004: Bounded linear non-backtracking glob rules
# ---------------------------------------------------------------------------


def test_r_fplg_004_glob_collapses_stars_splits_segments_and_supports_label() -> None:
    """R-FPLG-004/1: Collapse `*`, split `glob_segments`, keep `compiled_regex=None`, accept bounds."""
    q = _q()
    max_len_glob = "a" * q.MAX_GLOB_LEN
    eight_star_glob = "*".join(["a"] * (q.MAX_GLOB_STARS + 1))

    spec = q.parse_query_lines(
        "\n".join(
            [
                "g:PN6??5** # part",
                "GLOB:A**B?C***D",
                "G:PN6??5",
                "glob:A ~B",
                f"g:{max_len_glob}",
                f"g:{eight_star_glob}",
            ]
        )
    )

    assert len(spec.lines) == 6
    assert all(ln.error is None for ln in spec.lines)
    assert all(ln.kind == "glob" for ln in spec.lines)
    assert all(ln.case_sensitive is False for ln in spec.lines)
    assert all(ln.compiled_regex is None for ln in spec.lines)

    first = spec.lines[0]
    assert first.pattern == "PN6??5*"
    assert first.label == "part"
    assert isinstance(first.glob_segments, tuple)
    assert "PN6??5" in first.glob_segments
    assert all("*" not in seg for seg in first.glob_segments)

    second = spec.lines[1]
    assert second.pattern == "A*B?C*D"
    assert second.glob_segments == ("A", "B?C", "D")

    third = spec.lines[2]
    assert third.pattern == "PN6??5"
    assert third.glob_segments == ("PN6??5",)

    fourth = spec.lines[3]
    assert fourth.pattern == "A ~B"
    assert fourth.glob_segments == ("A ~B",)

    fifth = spec.lines[4]
    assert len(fifth.pattern) == q.MAX_GLOB_LEN
    assert fifth.glob_segments == (max_len_glob,)

    sixth = spec.lines[5]
    assert sixth.pattern.count("*") == q.MAX_GLOB_STARS
    assert sixth.glob_segments == tuple(["a"] * (q.MAX_GLOB_STARS + 1))


def test_r_fplg_004_glob_rejects_length_above_128() -> None:
    """R-FPLG-004/2: Reject glob patterns longer than MAX_GLOB_LEN (128)."""
    q = _q()
    too_long = "a" * (q.MAX_GLOB_LEN + 1)
    spec = q.parse_query_lines(f"g:{too_long}")

    assert len(spec.lines) == 1
    ln = spec.lines[0]
    assert ln.kind == "glob"
    assert ln.error is not None
    assert ln.glob_segments == ()
    assert ln.compiled_regex is None


def test_r_fplg_004_glob_rejects_non_ascii_and_non_printable_bytes() -> None:
    """R-FPLG-004/3: Reject non-ASCII and non-printable ASCII characters in glob rules."""
    q = _q()
    bad_globs = [
        "g:café*",
        "glob:BOOT_Ω?",
        "g:abc\x01def",
        "g:abc\x7fdef",
        "g:abc\tdef",
    ]
    spec = q.parse_query_lines("\n".join(bad_globs))

    assert len(spec.lines) == len(bad_globs)
    for ln in spec.lines:
        assert ln.kind == "glob"
        assert ln.error is not None
        assert ln.glob_segments == ()
        assert ln.compiled_regex is None


def test_r_fplg_004_glob_rejects_more_than_8_stars_after_collapse() -> None:
    """R-FPLG-004/4: Reject > 8 stars after collapse, while collapsed <= 8 stars pass."""
    q = _q()
    collapsed_eight = "**".join(["a"] * (q.MAX_GLOB_STARS + 1))
    nine_stars = "*".join(["a"] * (q.MAX_GLOB_STARS + 2))
    spec = q.parse_query_lines(f"g:{collapsed_eight}\ng:{nine_stars}")

    assert len(spec.lines) == 2

    ok_line = spec.lines[0]
    assert ok_line.kind == "glob"
    assert ok_line.error is None
    assert ok_line.pattern.count("*") == q.MAX_GLOB_STARS
    assert ok_line.compiled_regex is None

    bad_line = spec.lines[1]
    assert bad_line.kind == "glob"
    assert bad_line.error is not None
    assert bad_line.glob_segments == ()
    assert bad_line.compiled_regex is None


def test_r_fplg_004_glob_rejects_star_only_wildcards() -> None:
    """R-FPLG-004/5: Reject wildcard-only `*` glob patterns."""
    q = _q()
    spec = q.parse_query_lines("g:*\ng:***\nglob:** # all stars")

    assert len(spec.lines) == 3
    for ln in spec.lines:
        assert ln.kind == "glob"
        assert ln.error is not None
        assert ln.glob_segments == ()
        assert ln.compiled_regex is None


def test_r_fplg_004_glob_treats_regex_metacharacters_literally_without_regex_compile() -> None:
    """R-FPLG-004/6: Regex metacharacters stay literal in `glob_segments` with `compiled_regex=None`."""
    q = _q()
    assert q.MAX_GLOB_LEN == 128
    assert q.MAX_GLOB_STARS == 8
    assert q.MAX_GLOB_WILDCARD_SPAN == 64

    literal_meta = r"v1.0+(a|b)[0-9]^$\?"
    split_meta = "a.b+c(d)[e]*f^g$h"
    backtrack_bait = "*".join(["a"] * q.MAX_GLOB_STARS) + "*b"
    spec = q.parse_query_lines(
        f"g:{literal_meta}\nglob:{split_meta}\ng:{backtrack_bait}"
    )

    assert len(spec.lines) == 3
    for ln in spec.lines:
        assert ln.kind == "glob"
        assert ln.error is None
        assert ln.compiled_regex is None

    assert spec.lines[0].glob_segments == (literal_meta,)
    assert spec.lines[1].glob_segments == ("a.b+c(d)[e]", "f^g$h")
    assert spec.lines[2].glob_segments == tuple(["a"] * q.MAX_GLOB_STARS + ["b"])


# ---------------------------------------------------------------------------
# R-FPLG-005: Bounded ASCII regex rules (`re:`, `r:`, `re!:`, `r!:`)
# ---------------------------------------------------------------------------


def test_r_fplg_005_re_and_r_compile_case_insensitive_bytes_regex() -> None:
    """R-FPLG-005/1: `re:` and `r:` compile case-insensitive ASCII bytes regexes."""
    q = _q()
    spec = q.parse_query_lines("re:PN[0-9]{4}\nr:Boot_Ver\nRE:CAL_[A-F]{2}\nR:SwRev")

    assert len(spec.lines) == 4
    for ln in spec.lines:
        assert ln.kind == "re"
        assert ln.case_sensitive is False
        assert ln.error is None
        assert isinstance(ln.compiled_regex, re.Pattern)
        assert isinstance(ln.compiled_regex.pattern, bytes)
        assert bool(ln.compiled_regex.flags & re.IGNORECASE)

    assert spec.lines[0].compiled_regex.search(b"PN1234") is not None
    assert spec.lines[0].compiled_regex.search(b"pn1234") is not None
    assert spec.lines[0].compiled_regex.search(b"PN12") is None
    assert spec.lines[1].compiled_regex.search(b"BOOT_VER") is not None
    assert spec.lines[2].compiled_regex.search(b"cal_ab") is not None
    assert spec.lines[3].compiled_regex.search(b"swrev") is not None


def test_r_fplg_005_re_bang_and_r_bang_compile_case_sensitive_bytes_regex() -> None:
    """R-FPLG-005/2: `re!:` and `r!:` compile case-sensitive ASCII bytes regexes."""
    q = _q()
    spec = q.parse_query_lines("r!:PL/s\nre!:BootVer_[0-9]{2}\nR!:ECU\nRE!:CalMap")

    assert len(spec.lines) == 4
    for ln in spec.lines:
        assert ln.kind == "re!"
        assert ln.case_sensitive is True
        assert ln.error is None
        assert isinstance(ln.compiled_regex, re.Pattern)
        assert isinstance(ln.compiled_regex.pattern, bytes)
        assert not bool(ln.compiled_regex.flags & re.IGNORECASE)

    pl_rx = spec.lines[0].compiled_regex
    assert pl_rx.search(b"PL/s") is not None
    assert pl_rx.search(b"pl/s") is None
    assert pl_rx.search(b"PL/S") is None

    boot_rx = spec.lines[1].compiled_regex
    assert boot_rx.search(b"BootVer_07") is not None
    assert boot_rx.search(b"bootver_07") is None


def test_r_fplg_005_regex_splits_whitespace_hash_label_only() -> None:
    """R-FPLG-005/3: Split whitespace-preceded `#` label while keeping attached `#` in regex."""
    q = _q()
    spec = q.parse_query_lines(
        "re:VER_[0-9]{2} # version\nr!:REV#[0-9]{1,2} # rev tag"
    )

    assert len(spec.lines) == 2

    first = spec.lines[0]
    assert first.kind == "re"
    assert first.pattern == "VER_[0-9]{2}"
    assert first.label == "version"
    assert first.error is None
    assert first.compiled_regex is not None
    m1 = first.compiled_regex.search(b"ver_42 # version")
    assert m1 is not None
    assert m1.group(0) == b"ver_42"

    second = spec.lines[1]
    assert second.kind == "re!"
    assert second.pattern == "REV#[0-9]{1,2}"
    assert second.label == "rev tag"
    assert second.error is None
    assert second.compiled_regex is not None
    assert second.compiled_regex.search(b"REV#9") is not None
    assert second.compiled_regex.search(b"rev#9") is None


def test_r_fplg_005_regex_supports_bounded_ascii_alternation_and_max_repeat() -> None:
    """R-FPLG-005/4: Safe bounded ASCII alternation and 64-repeat limit compile and match."""
    q = _q()
    spec = q.parse_query_lines(
        f"r:(FOO|BAR)[0-9]{{2}}\nr:CAL_[0-9]{{{q.MAX_REGEX_REPEAT}}}"
    )

    assert len(spec.lines) == 2
    assert all(ln.error is None and ln.compiled_regex is not None for ln in spec.lines)

    alt_rx = spec.lines[0].compiled_regex
    assert alt_rx.search(b"foo12") is not None
    assert alt_rx.search(b"BAR99") is not None
    assert alt_rx.search(b"BAZ99") is None

    rep_rx = spec.lines[1].compiled_regex
    assert rep_rx.search(b"cal_" + b"7" * q.MAX_REGEX_REPEAT) is not None
    assert rep_rx.search(b"cal_" + b"7" * (q.MAX_REGEX_REPEAT - 1)) is None


# ---------------------------------------------------------------------------
# R-FPLG-006: Regex safety AST rejections (ReDoS / hostile patterns)
# ---------------------------------------------------------------------------


def test_r_fplg_006_rejects_regex_exceeding_256_chars() -> None:
    """R-FPLG-006/1: Reject regex patterns longer than MAX_REGEX_LEN (256)."""
    q = _q()
    assert q.MAX_REGEX_LEN == 256
    too_long = "a" * (q.MAX_REGEX_LEN + 1)

    reason = q.check_regex_safety(too_long)
    assert isinstance(reason, str) and len(reason) > 0

    spec = q.parse_query_lines(f"re:{too_long}\nre!:{too_long}")
    assert len(spec.lines) == 2
    for ln in spec.lines:
        assert ln.error is not None
        assert ln.compiled_regex is None


def test_r_fplg_006_rejects_non_ascii_regex() -> None:
    """R-FPLG-006/2: Reject regex patterns containing non-ASCII characters."""
    q = _q()
    for pat in ("café[0-9]+", "BOOT_Ω", "señal"):
        reason = q.check_regex_safety(pat)
        assert isinstance(reason, str) and len(reason) > 0

        spec = q.parse_query_lines(f"r:{pat}")
        assert len(spec.lines) == 1
        assert spec.lines[0].kind == "re"
        assert spec.lines[0].error is not None
        assert spec.lines[0].compiled_regex is None


def test_r_fplg_006_rejects_invalid_regex_syntax_without_raising() -> None:
    """R-FPLG-006/3: Reject malformed regex syntax without raising re.error."""
    q = _q()
    bad_patterns = ("(unclosed", "[a-z", "*dangling", "\\", "(?P<bad")
    for pat in bad_patterns:
        reason = q.check_regex_safety(pat)
        assert isinstance(reason, str) and len(reason) > 0

    spec = q.parse_query_lines("\n".join(f"re:{p}" for p in bad_patterns))
    assert len(spec.lines) == len(bad_patterns)
    for ln in spec.lines:
        assert ln.kind == "re"
        assert ln.error is not None
        assert ln.compiled_regex is None


def test_r_fplg_006_rejects_backreferences_lookarounds_and_conditionals() -> None:
    """R-FPLG-006/4: Reject backreferences, lookarounds, and conditional groups."""
    q = _q()
    hostile = (
        r"(a)\1",
        r"foo(?=bar)",
        r"foo(?!bar)",
        r"(?<=foo)bar",
        r"(?<!foo)bar",
        r"(a)(?(1)b|c)",
    )
    for pat in hostile:
        reason = q.check_regex_safety(pat)
        assert isinstance(reason, str) and len(reason) > 0, f"expected rejection for {pat!r}"

    spec = q.parse_query_lines("\n".join(f"r:{p}" for p in hostile))
    assert len(spec.lines) == len(hostile)
    for ln in spec.lines:
        assert ln.error is not None
        assert ln.compiled_regex is None


def test_r_fplg_006_rejects_nested_quantifiers_including_fixed_multipliers() -> None:
    """R-FPLG-006/5: Reject nested quantifiers including fixed nested multipliers."""
    q = _q()
    hostile = (
        "(a+)+",
        "(a*)*",
        "(a+?)+",
        "([0-9]+)*",
        "(a{1,5}){1,5}",
        "(a{8}){8}",
    )
    for pat in hostile:
        reason = q.check_regex_safety(pat)
        assert isinstance(reason, str) and len(reason) > 0, f"expected rejection for {pat!r}"

    spec = q.parse_query_lines("\n".join(f"re!:{p}" for p in hostile))
    assert len(spec.lines) == len(hostile)
    for ln in spec.lines:
        assert ln.kind == "re!"
        assert ln.error is not None
        assert ln.compiled_regex is None


def test_r_fplg_006_rejects_quantified_alternations() -> None:
    """R-FPLG-006/6: Reject quantified alternations (`BRANCH` under repeat)."""
    q = _q()
    hostile = ("(a|b)+", "(ab|cd)*", "(foo|bar){2,4}", "(x|y)?")
    for pat in hostile:
        reason = q.check_regex_safety(pat)
        assert isinstance(reason, str) and len(reason) > 0, f"expected rejection for {pat!r}"

    spec = q.parse_query_lines("\n".join(f"re:{p}" for p in hostile))
    assert len(spec.lines) == len(hostile)
    for ln in spec.lines:
        assert ln.error is not None
        assert ln.compiled_regex is None


def test_r_fplg_006_rejects_repeats_above_64() -> None:
    """R-FPLG-006/7: Reject explicit repeat counts above MAX_REGEX_REPEAT (64)."""
    q = _q()
    assert q.MAX_REGEX_REPEAT == 64
    over = q.MAX_REGEX_REPEAT + 1
    hostile = (
        f"a{{{over}}}",
        f"a{{1,{over}}}",
        "[0-9]{100}",
        f"a{{{over},}}",
    )
    for pat in hostile:
        reason = q.check_regex_safety(pat)
        assert isinstance(reason, str) and len(reason) > 0, f"expected rejection for {pat!r}"

    spec = q.parse_query_lines("\n".join(f"r:{p}" for p in hostile))
    assert len(spec.lines) == len(hostile)
    for ln in spec.lines:
        assert ln.error is not None
        assert ln.compiled_regex is None


def test_r_fplg_006_rejects_multiple_wide_or_excessive_var_quantifiers_in_branch() -> None:
    """R-FPLG-006/8: Reject > 1 wide variable quantifier or > 4 variable quantifiers in one branch."""
    q = _q()
    assert q.MAX_REGEX_WIDE_SPAN == 16
    assert q.MAX_REGEX_WIDE_REPEATS_PER_BRANCH == 1
    assert q.MAX_REGEX_VAR_REPEATS_PER_BRANCH == 4

    wide_span = q.MAX_REGEX_WIDE_SPAN + 1
    hostile = (
        "a.*a.*b",
        "a.*a.*a.*b",
        "[a-z]+_[0-9]+",
        "a.*?b.*?",
        f"a{{0,{wide_span}}}b{{0,{wide_span}}}",
        "a?b?c?d?e?",
        "a{1,2}b{1,2}c{1,2}d{1,2}e{1,2}",
    )
    for pat in hostile:
        reason = q.check_regex_safety(pat)
        assert isinstance(reason, str) and len(reason) > 0, f"expected rejection for {pat!r}"

    spec = q.parse_query_lines("\n".join(f"re:{p}" for p in hostile))
    assert len(spec.lines) == len(hostile)
    for ln in spec.lines:
        assert ln.error is not None
        assert ln.compiled_regex is None


def test_r_fplg_006_accepts_safe_boundary_regex_patterns() -> None:
    """R-FPLG-006/9: Safe regex boundaries are accepted by `check_regex_safety`."""
    q = _q()
    safe_patterns = (
        "PN[0-9]{4}",
        "a" * q.MAX_REGEX_LEN,
        f"a{{{q.MAX_REGEX_REPEAT}}}",
        "PN.*2026",
        "FOO.*1|BAR.*2",
        f"a{{0,{q.MAX_REGEX_WIDE_SPAN}}}b{{0,{q.MAX_REGEX_WIDE_SPAN}}}",
        "a{1,2}b{1,2}c{1,2}d{1,2}",
        "(FOO|BAR)[0-9]{2}",
    )
    for pat in safe_patterns:
        assert q.check_regex_safety(pat) is None, f"expected safe pattern {pat!r}"


# ---------------------------------------------------------------------------
# R-FPLG-007: Valid hex byte rules with wildcards and contiguous even tokens
# ---------------------------------------------------------------------------


def test_r_fplg_007_hex_decodes_whitespace_separated_bytes() -> None:
    """R-FPLG-007/1: Decode whitespace-separated hex byte pairs under `hex:` / `h:`."""
    q = _q()
    spec = q.parse_query_lines("h:1A 2b FF 00\nHEX:de ad\nH:01\t02")

    assert len(spec.lines) == 3
    assert [(ln.kind, ln.hex_bytes, ln.case_sensitive, ln.compiled_regex, ln.error) for ln in spec.lines] == [
        ("hex", (0x1A, 0x2B, 0xFF, 0x00), False, None, None),
        ("hex", (0xDE, 0xAD), False, None, None),
        ("hex", (0x01, 0x02), False, None, None),
    ]


def test_r_fplg_007_hex_decodes_wildcards_and_contiguous_even_tokens() -> None:
    """R-FPLG-007/2: Decode `??` wildcards to `None` and contiguous even-length hex tokens."""
    q = _q()
    spec = q.parse_query_lines(
        "h:1A ?? 20\nhex:DEADBEEF 0102\nh:?? DE ?? AD ??"
    )

    assert len(spec.lines) == 3
    assert spec.lines[0].hex_bytes == (0x1A, None, 0x20)
    assert spec.lines[1].hex_bytes == (0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02)
    assert spec.lines[2].hex_bytes == (None, 0xDE, None, 0xAD, None)
    assert all(ln.kind == "hex" and ln.error is None for ln in spec.lines)


def test_r_fplg_007_hex_splits_first_hash_label() -> None:
    """R-FPLG-007/3: Split optional label at first `#` (with or without preceding space)."""
    q = _q()
    spec = q.parse_query_lines("h:DE AD#magic\nhex:00 FF # sync word")

    assert len(spec.lines) == 2
    assert spec.lines[0].hex_bytes == (0xDE, 0xAD)
    assert spec.lines[0].label == "magic"
    assert spec.lines[0].error is None

    assert spec.lines[1].hex_bytes == (0x00, 0xFF)
    assert spec.lines[1].label == "sync word"
    assert spec.lines[1].error is None


def test_r_fplg_007_hex_accepts_exact_128_byte_boundary() -> None:
    """R-FPLG-007/4: Accept exact MAX_HEX_PATTERN_BYTES (128) spaced and contiguous patterns."""
    q = _q()
    assert q.MAX_HEX_PATTERN_BYTES == 128

    spaced = " ".join(["AA"] * q.MAX_HEX_PATTERN_BYTES)
    contiguous = "AB" * q.MAX_HEX_PATTERN_BYTES
    spec = q.parse_query_lines(f"h:{spaced}\nhex:{contiguous}")

    assert len(spec.lines) == 2
    assert spec.lines[0].error is None
    assert spec.lines[0].hex_bytes == (0xAA,) * q.MAX_HEX_PATTERN_BYTES
    assert spec.lines[1].error is None
    assert spec.lines[1].hex_bytes == (0xAB,) * q.MAX_HEX_PATTERN_BYTES


# ---------------------------------------------------------------------------
# R-FPLG-008: Invalid hex byte rule rejections
# ---------------------------------------------------------------------------


def test_r_fplg_008_hex_rejects_empty_pattern() -> None:
    """R-FPLG-008/1: Reject empty `hex:` / `h:` rules including label-only lines."""
    q = _q()
    spec = q.parse_query_lines("h:\nhex:   \nh: # only label")

    assert len(spec.lines) == 3
    for ln in spec.lines:
        assert ln.kind == "hex"
        assert ln.error is not None
        assert ln.hex_bytes == ()


def test_r_fplg_008_hex_rejects_odd_length_tokens() -> None:
    """R-FPLG-008/2: Reject odd-length hex tokens."""
    q = _q()
    spec = q.parse_query_lines("h:A\nh:123\nhex:DE ADB\nh:???")

    assert len(spec.lines) == 4
    for ln in spec.lines:
        assert ln.kind == "hex"
        assert ln.error is not None
        assert ln.hex_bytes == ()


def test_r_fplg_008_hex_rejects_mixed_wildcard_nibbles() -> None:
    """R-FPLG-008/3: Reject mixed-wildcard nibbles like `A?` or `?F`."""
    q = _q()
    spec = q.parse_query_lines("h:A?\nh:?A\nhex:12 ?F 34\nh:1?20")

    assert len(spec.lines) == 4
    for ln in spec.lines:
        assert ln.kind == "hex"
        assert ln.error is not None
        assert ln.hex_bytes == ()


def test_r_fplg_008_hex_rejects_non_hex_characters() -> None:
    """R-FPLG-008/4: Reject non-hex characters inside hex patterns."""
    q = _q()
    spec = q.parse_query_lines("h:GG\nhex:1A ZZ\nh:0x1A\nh:1A,2B")

    assert len(spec.lines) == 4
    for ln in spec.lines:
        assert ln.kind == "hex"
        assert ln.error is not None
        assert ln.hex_bytes == ()


def test_r_fplg_008_hex_rejects_all_wildcard_rules() -> None:
    """R-FPLG-008/5: Reject hex patterns composed solely of `??` wildcards."""
    q = _q()
    spec = q.parse_query_lines("h:??\nhex:?? ?? ??")

    assert len(spec.lines) == 2
    for ln in spec.lines:
        assert ln.kind == "hex"
        assert ln.error is not None
        assert ln.hex_bytes == ()


def test_r_fplg_008_hex_rejects_patterns_exceeding_128_bytes() -> None:
    """R-FPLG-008/6: Reject hex patterns exceeding MAX_HEX_PATTERN_BYTES (128)."""
    q = _q()
    over = q.MAX_HEX_PATTERN_BYTES + 1
    spaced = " ".join(["AA"] * over)
    contiguous = "01" * over
    spec = q.parse_query_lines(f"h:{spaced}\nhex:{contiguous}")

    assert len(spec.lines) == 2
    for ln in spec.lines:
        assert ln.kind == "hex"
        assert ln.error is not None
        assert ln.hex_bytes == ()


# ---------------------------------------------------------------------------
# R-FPLG-009: Valid strict unsigned 32-bit hex memory addresses
# ---------------------------------------------------------------------------


def test_r_fplg_009_addr_parses_0x_and_0X_shorthand_boundaries() -> None:
    """R-FPLG-009/1: Parse `0x` and `0X` shorthands including `0x0` and `0xFFFFFFFF`."""
    q = _q()
    assert q.MAX_ADDR_VALUE == 0xFFFFFFFF

    spec = q.parse_query_lines("0x0\n0x8000\n0XDEADBEEF\n0xFFFFFFFF")

    assert len(spec.lines) == 4
    assert [(ln.kind, ln.address, ln.case_sensitive, ln.error) for ln in spec.lines] == [
        ("addr", 0x0, False, None),
        ("addr", 0x8000, False, None),
        ("addr", 0xDEADBEEF, False, None),
        ("addr", 0xFFFFFFFF, False, None),
    ]


def test_r_fplg_009_addr_parses_explicit_prefix_case_insensitively() -> None:
    """R-FPLG-009/2: Parse explicit `addr:` / `ADDR:` with or without inner `0x` / `0X`."""
    q = _q()
    spec = q.parse_query_lines(
        "addr:0x80080000\nADDR:80080000\nAddr:0X00001000"
    )

    assert len(spec.lines) == 3
    assert [(ln.kind, ln.address, ln.error) for ln in spec.lines] == [
        ("addr", 0x80080000, None),
        ("addr", 0x80080000, None),
        ("addr", 0x1000, None),
    ]


def test_r_fplg_009_addr_allows_interior_underscores() -> None:
    """R-FPLG-009/3: Allow interior underscores in `0x`, `0X`, and `addr:` addresses."""
    q = _q()
    spec = q.parse_query_lines(
        "0x8008_0000\n0X80_08_00_00\naddr:FF_FF_FF_FF\naddr:0x0001_0002"
    )

    assert len(spec.lines) == 4
    assert [(ln.kind, ln.address, ln.error) for ln in spec.lines] == [
        ("addr", 0x80080000, None),
        ("addr", 0x80080000, None),
        ("addr", 0xFFFFFFFF, None),
        ("addr", 0x00010002, None),
    ]


def test_r_fplg_009_addr_splits_optional_hash_label() -> None:
    """R-FPLG-009/4: Split optional `#` label (spaced or attached) on address rules."""
    q = _q()
    spec = q.parse_query_lines(
        "0x8008_0000 # cal\n0x1000#reset_vec\naddr:0x2000 # calibration base"
    )

    assert len(spec.lines) == 3
    assert [(ln.kind, ln.address, ln.label, ln.error) for ln in spec.lines] == [
        ("addr", 0x80080000, "cal", None),
        ("addr", 0x1000, "reset_vec", None),
        ("addr", 0x2000, "calibration base", None),
    ]


# ---------------------------------------------------------------------------
# R-FPLG-010: Invalid address rejections
# ---------------------------------------------------------------------------


def test_r_fplg_010_addr_rejects_malformed_or_empty_addresses() -> None:
    """R-FPLG-010/1: Reject empty, non-hex, or multi-token address lines."""
    q = _q()
    bad = ("0x", "0X", "addr:", "addr:0x", "0xZZZZ", "0x1000 2000", "addr:not_hex")
    spec = q.parse_query_lines("\n".join(bad))

    assert len(spec.lines) == len(bad)
    for ln in spec.lines:
        assert ln.kind == "addr"
        assert ln.error is not None
        assert ln.address is None


def test_r_fplg_010_addr_rejects_signed_addresses() -> None:
    """R-FPLG-010/2: Reject signed address forms (`+` / `-`) under `addr:` and `0x`."""
    q = _q()
    bad = ("addr:+0x10", "addr:-0x10", "addr:+1000", "addr:-1", "0x+10", "0x-10")
    spec = q.parse_query_lines("\n".join(bad))

    assert len(spec.lines) == len(bad)
    for ln in spec.lines:
        assert ln.kind == "addr"
        assert ln.error is not None
        assert ln.address is None


def test_r_fplg_010_addr_rejects_leading_underscores() -> None:
    """R-FPLG-010/3: Reject leading underscores in `0x`, `0X`, and `addr:` addresses."""
    q = _q()
    bad = ("0x_1000", "0X_FF", "addr:_1000", "addr:0x_1000")
    spec = q.parse_query_lines("\n".join(bad))

    assert len(spec.lines) == len(bad)
    for ln in spec.lines:
        assert ln.kind == "addr"
        assert ln.error is not None
        assert ln.address is None


def test_r_fplg_010_addr_rejects_trailing_underscores() -> None:
    """R-FPLG-010/4: Reject trailing underscores in `0x`, `0X`, and `addr:` addresses."""
    q = _q()
    bad = ("0x1000_", "0XFF_", "addr:1000_", "addr:0x1000_")
    spec = q.parse_query_lines("\n".join(bad))

    assert len(spec.lines) == len(bad)
    for ln in spec.lines:
        assert ln.kind == "addr"
        assert ln.error is not None
        assert ln.address is None


def test_r_fplg_010_addr_rejects_addresses_above_uint32_max() -> None:
    """R-FPLG-010/5: Reject hex addresses exceeding `0xFFFFFFFF`."""
    q = _q()
    bad = (
        "0x100000000",
        "0x1_0000_0000",
        "0xFFFFFFFFFF",
        "addr:0x100000000",
        "addr:100000000",
    )
    spec = q.parse_query_lines("\n".join(bad))

    assert len(spec.lines) == len(bad)
    for ln in spec.lines:
        assert ln.kind == "addr"
        assert ln.error is not None
        assert ln.address is None


# ---------------------------------------------------------------------------
# R-FPLG-011: A2L glob rules (`a2l:`, `a:`)
# ---------------------------------------------------------------------------


def test_r_fplg_011_a2l_emits_case_insensitive_exact_rule() -> None:
    """R-FPLG-011/1: `a2l:` and `a:` (case-insensitive prefix) emit case-insensitive A2L rules."""
    q = _q()
    spec = q.parse_query_lines("a2l:Eng_Speed\na:Veh_Spd\nA2L:Cal_Rev\nA:Trq_Lim")

    assert len(spec.lines) == 4
    assert [(ln.kind, ln.pattern, ln.label, ln.case_sensitive, ln.error) for ln in spec.lines] == [
        ("a2l", "Eng_Speed", "", False, None),
        ("a2l", "Veh_Spd", "", False, None),
        ("a2l", "Cal_Rev", "", False, None),
        ("a2l", "Trq_Lim", "", False, None),
    ]


def test_r_fplg_011_a2l_supports_star_and_question_wildcards() -> None:
    """R-FPLG-011/2: `a2l:` / `a:` rules accept `*` and `?` wildcards without error."""
    q = _q()
    spec = q.parse_query_lines("a:Eng_*\na2l:Cal_??_Map*\nA:*Trq*")

    assert len(spec.lines) == 3
    assert [(ln.kind, ln.pattern, ln.case_sensitive, ln.error) for ln in spec.lines] == [
        ("a2l", "Eng_*", False, None),
        ("a2l", "Cal_??_Map*", False, None),
        ("a2l", "*Trq*", False, None),
    ]


def test_r_fplg_011_a2l_splits_optional_hash_label() -> None:
    """R-FPLG-011/3: Split optional `#` label (spaced or attached) on `a2l:` / `a:` rules."""
    q = _q()
    spec = q.parse_query_lines("a:Eng_* # engine signals\na2l:Cal_Base#cal")

    assert len(spec.lines) == 2
    assert [(ln.kind, ln.pattern, ln.label, ln.error) for ln in spec.lines] == [
        ("a2l", "Eng_*", "engine signals", None),
        ("a2l", "Cal_Base", "cal", None),
    ]


# ---------------------------------------------------------------------------
# R-FPLG-012: Empty patterns, non-ASCII rejection, and error isolation
# ---------------------------------------------------------------------------


def test_r_fplg_012_empty_pattern_after_any_prefix_records_error() -> None:
    """R-FPLG-012/1: Empty pattern after any reserved prefix records a structured error."""
    q = _q()
    cases = [
        ("txt:", "txt"),
        ("t:", "txt"),
        ("glob:", "glob"),
        ("g: # lbl", "glob"),
        ("re:", "re"),
        ("r: # lbl", "re"),
        ("re!:", "re!"),
        ("r!:   ", "re!"),
        ("hex:", "hex"),
        ("h: # lbl", "hex"),
        ("addr:", "addr"),
        ("0x # lbl", "addr"),
        ("a2l:", "a2l"),
        ("a: # lbl", "a2l"),
    ]
    spec = q.parse_query_lines("\n".join(raw for raw, _ in cases))

    assert len(spec.lines) == len(cases)
    for ln, (_, expected_kind) in zip(spec.lines, cases, strict=True):
        assert ln.kind == expected_kind
        assert ln.error is not None


def test_r_fplg_012_non_ascii_in_txt_records_error() -> None:
    """R-FPLG-012/2: Non-ASCII characters in plain `txt` and explicit `txt:`/`t:` record errors."""
    q = _q()
    spec = q.parse_query_lines("café\ntxt:BOOT_Ω\nt:señal")

    assert len(spec.lines) == 3
    for ln in spec.lines:
        assert ln.kind == "txt"
        assert ln.error is not None


def test_r_fplg_012_non_ascii_in_glob_records_error() -> None:
    """R-FPLG-012/3: Non-ASCII characters in `glob:` / `g:` record errors."""
    q = _q()
    spec = q.parse_query_lines("glob:PN_é*\ng:Ω??")

    assert len(spec.lines) == 2
    for ln in spec.lines:
        assert ln.kind == "glob"
        assert ln.error is not None
        assert ln.glob_segments == ()


def test_r_fplg_012_non_ascii_in_regex_records_error() -> None:
    """R-FPLG-012/4: Non-ASCII characters in `re:` / `r:` / `re!:` / `r!:` record errors."""
    q = _q()
    spec = q.parse_query_lines("re:SW_é+\nr!:Ω[0-9]")

    assert len(spec.lines) == 2
    assert spec.lines[0].kind == "re"
    assert spec.lines[0].error is not None
    assert spec.lines[0].compiled_regex is None
    assert spec.lines[1].kind == "re!"
    assert spec.lines[1].error is not None
    assert spec.lines[1].compiled_regex is None


def test_r_fplg_012_errors_do_not_abort_valid_sibling_lines() -> None:
    """R-FPLG-012/5: Invalid lines never abort parsing of preceding or following valid lines."""
    q = _q()
    raw = "\n".join(
        [
            "re:(a+)+",
            "BOOT_OK # first valid",
            "h:GG",
            "0x8000 # valid addr",
            "café",
            "a:Eng_* # valid a2l",
            "0x100000000",
            "h:DE AD # trailing valid",
        ]
    )
    spec = q.parse_query_lines(raw)

    assert len(spec.lines) == 8
    assert [ln.line_number for ln in spec.lines] == [1, 2, 3, 4, 5, 6, 7, 8]

    # Invalid lines have non-empty errors.
    for idx in (0, 2, 4, 6):
        assert spec.lines[idx].error is not None

    # Valid lines before, between, and after invalid lines succeed cleanly.
    assert (spec.lines[1].kind, spec.lines[1].pattern, spec.lines[1].label, spec.lines[1].error) == (
        "txt",
        "BOOT_OK",
        "first valid",
        None,
    )
    assert (spec.lines[3].kind, spec.lines[3].address, spec.lines[3].label, spec.lines[3].error) == (
        "addr",
        0x8000,
        "valid addr",
        None,
    )
    assert (spec.lines[5].kind, spec.lines[5].pattern, spec.lines[5].label, spec.lines[5].error) == (
        "a2l",
        "Eng_*",
        "valid a2l",
        None,
    )
    assert (spec.lines[7].kind, spec.lines[7].hex_bytes, spec.lines[7].label, spec.lines[7].error) == (
        "hex",
        (0xDE, 0xAD),
        "trailing valid",
        None,
    )


# ---------------------------------------------------------------------------
# R-FPLG-013: Input character and line-count caps with truncation warning
# ---------------------------------------------------------------------------


def test_r_fplg_013_truncates_raw_text_exceeding_65536_chars_with_warning() -> None:
    """R-FPLG-013/1: Truncate raw text > MAX_QUERY_TEXT_CHARS (65536) and emit warning."""
    q = _q()
    assert q.MAX_QUERY_TEXT_CHARS == 65536

    prefix = "FIRST_RULE\n"
    pad_len = q.MAX_QUERY_TEXT_CHARS - len(prefix) - 2 + 25
    over_text = prefix + "# " + ("y" * pad_len) + "\nBEYOND_CHAR_CAP"
    assert len(over_text) > q.MAX_QUERY_TEXT_CHARS

    spec = q.parse_query_lines(over_text)

    assert spec.truncated is True
    assert len(spec.warnings) >= 1
    assert all(isinstance(w, str) and len(w) > 0 for w in spec.warnings)
    patterns = [ln.pattern for ln in spec.lines]
    assert "FIRST_RULE" in patterns
    assert "BEYOND_CHAR_CAP" not in patterns


def test_r_fplg_013_truncates_rules_exceeding_200_lines_with_warning() -> None:
    """R-FPLG-013/2: Truncate > MAX_QUERY_LINES (200) non-empty non-comment lines with warning."""
    q = _q()
    assert q.MAX_QUERY_LINES == 200

    total_rules = q.MAX_QUERY_LINES + 5
    raw = "\n".join(f"rule_{i:03d}" for i in range(1, total_rules + 1))
    assert len(raw) <= q.MAX_QUERY_TEXT_CHARS

    spec = q.parse_query_lines(raw)

    assert spec.truncated is True
    assert len(spec.warnings) >= 1
    assert all(isinstance(w, str) and len(w) > 0 for w in spec.warnings)
    assert len(spec.lines) == q.MAX_QUERY_LINES
    assert spec.lines[0].pattern == "rule_001"
    assert spec.lines[-1].pattern == f"rule_{q.MAX_QUERY_LINES:03d}"


def test_r_fplg_013_exact_char_and_line_caps_do_not_truncate() -> None:
    """R-FPLG-013/3: Inputs at exact 65536-char and 200-rule caps do not trigger truncation."""
    q = _q()

    # Exact char cap: 65536 chars containing 1 valid rule after a comment.
    tail = "\nVALID_AT_CAP"
    pad_len = q.MAX_QUERY_TEXT_CHARS - 2 - len(tail)
    exact_chars = "# " + ("x" * pad_len) + tail
    assert len(exact_chars) == q.MAX_QUERY_TEXT_CHARS

    spec_chars = q.parse_query_lines(exact_chars)
    assert spec_chars.truncated is False
    assert spec_chars.warnings == ()
    assert len(spec_chars.lines) == 1
    assert spec_chars.lines[0].line_number == 2
    assert spec_chars.lines[0].pattern == "VALID_AT_CAP"

    # Exact line cap: 200 active lines plus 20 comment/blank lines (do not count toward cap).
    comment_header = ["# comment"] * 10 + [""] * 10
    exact_rules = [f"item_{i:03d}" for i in range(1, q.MAX_QUERY_LINES + 1)]
    exact_lines_text = "\n".join(comment_header + exact_rules)
    assert len(exact_lines_text) <= q.MAX_QUERY_TEXT_CHARS

    spec_lines = q.parse_query_lines(exact_lines_text)
    assert spec_lines.truncated is False
    assert spec_lines.warnings == ()
    assert len(spec_lines.lines) == q.MAX_QUERY_LINES
    assert spec_lines.lines[0].line_number == 21
    assert spec_lines.lines[-1].pattern == f"item_{q.MAX_QUERY_LINES:03d}"


# ---------------------------------------------------------------------------
# R-FPLG-014: Hostile string sanitization and length capping
# ---------------------------------------------------------------------------


def test_r_fplg_014_strips_ansi_csi_and_esc_sequences() -> None:
    """R-FPLG-014/1: Strip ANSI CSI and ESC escape sequences in labels and parsed lines."""
    q = _q()
    cleaned = q.sanitize_query_label("\x1b[31;1mRED\x1b[0m \x1b7OK")
    assert cleaned == "RED OK"
    assert "\x1b" not in cleaned

    spec = q.parse_query_lines("0x8000 # \x1b[31mCalBase\x1b[0m")
    assert len(spec.lines) == 1
    ln = spec.lines[0]
    assert ln.error is None
    assert ln.label == "CalBase"
    assert "\x1b" not in ln.label
    assert "\x1b" not in ln.raw_line


def test_r_fplg_014_strips_osc_dcs_sos_pm_apc_escape_sequences() -> None:
    """R-FPLG-014/2: Strip OSC, DCS, SOS, PM, and APC sequences (BEL and ST terminated)."""
    q = _q()

    # Canonical OSC-52 + CSI + RLO combined payload.
    assert (
        q.sanitize_query_label("SW\x1b]52;c;YQ==\x07\x1b[31m\u202e PN", max_len=64)
        == "SW PN"
    )
    assert q.sanitize_query_label("A\x1b]0;window_title\x1b\\B") == "AB"
    assert q.sanitize_query_label("A\x1bP1$r0m\x1b\\B") == "AB"
    assert q.sanitize_query_label("A\x1bXsos_data\x1b\\B") == "AB"
    assert q.sanitize_query_label("A\x1b^pm_data\x1b\\B") == "AB"
    assert q.sanitize_query_label("A\x1b_apc_data\x1b\\B") == "AB"


def test_r_fplg_014_strips_c0_c1_controls_and_collapses_line_breaks() -> None:
    """R-FPLG-014/3: Strip C0/C1/DEL controls, collapse line breaks to spaces, trim outer space."""
    q = _q()

    ctrl_cleaned = q.sanitize_query_label("  A\x00B\x07C\x1fD\x7fE\x80F\x9aG  ")
    assert ctrl_cleaned == "ABCDEFG"
    # 8-bit C1 APC (0x9F) strips its payload through ST (0x9C) or end-of-string.
    assert q.sanitize_query_label("F\x9fapc_payload\x9cG") == "FG"
    assert q.sanitize_query_label("F\x9funterminated_apc") == "F"

    breaks_cleaned = q.sanitize_query_label("  line1\r\nline2\nline3\rline4  ")
    assert breaks_cleaned == "line1 line2 line3 line4"
    assert "\r" not in breaks_cleaned
    assert "\n" not in breaks_cleaned


def test_r_fplg_014_strips_unicode_bidi_overrides_and_isolates() -> None:
    """R-FPLG-014/4: Strip Unicode bidirectional override, embedding, and isolate characters."""
    q = _q()
    bidi_chars = (
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
        "\u200e",
        "\u200f",
    )
    hostile = "CAL" + "".join(bidi_chars) + "END"
    cleaned = q.sanitize_query_label(hostile)
    assert cleaned == "CALEND"
    for ch in bidi_chars:
        assert ch not in cleaned

    spec = q.parse_query_lines("0x1000 # \u202eSPOOF\u202c")
    assert len(spec.lines) == 1
    assert spec.lines[0].label == "SPOOF"
    assert "\u202e" not in spec.lines[0].raw_line


def test_r_fplg_014_caps_label_length_and_sanitizes_diagnostics() -> None:
    """R-FPLG-014/5: Cap length at max(0, max_len) (default 64) and sanitize error diagnostics."""
    q = _q()
    assert q.MAX_LABEL_LEN == 64

    assert q.sanitize_query_label("X" * 100) == "X" * q.MAX_LABEL_LEN
    assert q.sanitize_query_label("ABCDEF", max_len=3) == "ABC"
    assert q.sanitize_query_label("ABCDEF", max_len=0) == ""
    assert q.sanitize_query_label("ABCDEF", max_len=-5) == ""

    spec_len = q.parse_query_lines("0x1000 # " + "L" * 120)
    assert len(spec_len.lines) == 1
    assert len(spec_len.lines[0].label) == q.MAX_LABEL_LEN

    spec_err = q.parse_query_lines("re:(\x1b[31m\u202ebad")
    assert len(spec_err.lines) == 1
    ln = spec_err.lines[0]
    assert ln.error is not None
    assert "\x1b" not in ln.error
    assert "\u202e" not in ln.error
    assert "\x1b" not in ln.raw_line
    assert "\u202e" not in ln.raw_line


# ---------------------------------------------------------------------------
# R-FPLG-015: Canonical notation guide table and single-row inline cheat strip
# ---------------------------------------------------------------------------


def test_r_fplg_015_notation_guide_covers_all_seven_kinds_comments_and_labels() -> None:
    """R-FPLG-015/1: Notation guide covers all 7 Design 1 query kinds plus comment and label."""
    q = _q()
    guide = q.build_notation_guide()

    assert isinstance(guide, tuple)
    expected_kinds = {
        "txt",
        "glob",
        "re",
        "re!",
        "hex",
        "addr",
        "a2l",
        "comment",
        "label",
    }
    kinds_list = [hint.kind for hint in guide]
    assert set(kinds_list) == expected_kinds
    assert len(kinds_list) == len(expected_kinds)


def test_r_fplg_015_notation_guide_entries_are_complete_sanitized_and_frozen() -> None:
    """R-FPLG-015/2: Every NotationHint is frozen with complete sanitized fields and prefix tokens."""
    q = _q()
    guide = q.build_notation_guide()
    by_kind = {hint.kind: hint for hint in guide}

    required_tokens: dict[str, tuple[str, ...]] = {
        "txt": ("txt:", "t:"),
        "glob": ("glob:", "g:"),
        "re": ("re:", "r:"),
        "re!": ("re!:", "r!:"),
        "hex": ("hex:", "h:"),
        "addr": ("addr:", "0x"),
        "a2l": ("a2l:", "a:"),
        "comment": ("#",),
        "label": ("#",),
    }

    for kind, token_options in required_tokens.items():
        hint = by_kind[kind]
        assert isinstance(hint, q.NotationHint)
        assert isinstance(hint.syntax, str) and hint.syntax.strip() != ""
        assert isinstance(hint.example, str) and hint.example.strip() != ""
        assert isinstance(hint.summary, str) and hint.summary.strip() != ""
        assert isinstance(hint.aliases, tuple)
        assert all(isinstance(a, str) for a in hint.aliases)

        for field_val in (hint.syntax, hint.example, hint.summary, *hint.aliases):
            assert "\x1b" not in field_val
            assert "\n" not in field_val
            assert "\r" not in field_val

        combined = " ".join((hint.syntax, *hint.aliases)).lower()
        assert any(tok in combined for tok in token_options), (
            f"NotationHint({kind!r}) missing expected syntax token from {token_options}"
        )

        with pytest.raises((dataclasses.FrozenInstanceError, AttributeError)):
            hint.summary = "mutated"  # type: ignore[misc]


def test_r_fplg_015_inline_notation_strip_is_single_row_covering_all_forms() -> None:
    """R-FPLG-015/3: Inline cheat strip is single-line and covers all 7 forms plus `#` and `?`."""
    q = _q()
    strip = q.inline_notation_strip()

    assert isinstance(strip, str)
    assert strip.strip() != ""
    assert "\n" not in strip
    assert "\r" not in strip
    assert "\x1b" not in strip

    lower = strip.lower()
    assert "t:" in lower or "txt" in lower
    assert "g:" in lower or "glob:" in lower
    assert "r:" in lower or "re:" in lower
    assert "r!:" in lower or "re!:" in lower
    assert "h:" in lower or "hex:" in lower
    assert "0x" in lower or "addr:" in lower
    assert "a:" in lower or "a2l:" in lower
    assert "#" in strip
    assert "?" in strip


def test_r_fplg_006_rejects_branch_chains_choice_product_and_verbose_mode() -> None:
    """R-FPLG-006/10: Reject sequential BRANCH chains, multiplicative choice blowup, and (?x) verbose mode."""
    q = _q()
    assert q.MAX_REGEX_CHOICE_PRODUCT == 512
    assert q.MAX_REGEX_WIDE_CHOICE_PRODUCT == 4

    hostile = (
        "(a|)" * 6 + "b",
        "(aa|a)" * 6 + "b",
        ".*.{0,16}.{0,16}.{0,16}b",
        ".*.{0,16}b",
        "a{0,16}a{0,16}a{0,16}b",
        "(?x)(a|b) +",
        "(?x)PN [0-9]+",
    )
    for pat in hostile:
        reason = q.check_regex_safety(pat)
        assert isinstance(reason, str) and len(reason) > 0, f"expected rejection for {pat!r}"

    # Verify comment groups with '|' and literal '{foo}' are not false-positived as quantified alternations.
    assert q.check_regex_safety("((?#a|b)x)+") is None
    assert q.check_regex_safety("(a|b){foo}") is None


def test_r_fplg_012_non_printable_control_chars_in_txt_rejected() -> None:
    """R-FPLG-012/6: Reject raw ESC/OSC/C0/DEL control bytes in plain and explicit txt rules."""
    q = _q()
    raw = "\n".join(
        [
            "\x1b]52;c;YQ==\x07HELLO",
            "t:\x1b[31mRED",
            "txt:AB\x00CD",
            "GOOD_LINE",
            "t:DEL\x7fCHAR",
        ]
    )
    spec = q.parse_query_lines(raw)
    assert len(spec.lines) == 5
    for idx in (0, 1, 2, 4):
        assert spec.lines[idx].error is not None, f"expected error on line {idx + 1}"
    assert spec.lines[3].error is None
    assert spec.lines[3].kind == "txt"
    assert spec.lines[3].pattern == "GOOD_LINE"
