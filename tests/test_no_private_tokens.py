"""No private account, host or LAN-address token in any tracked text file.

Why: this repository is public. Run records (``.dev-flow/``), test docstrings and
compiled ``.pyc`` files once carried the operator's local account names, the
Linux runners' accounts and LAN addresses, and a runner host name; they were
redacted forward (the history keeps them). This law keeps them from coming back.

The tokens themselves must not be written here, so the test keeps only their
sha256 digests and lengths: every tracked text file is split into words
(letters, digits, ``_ . -``), each word of a listed length is hashed, and a
digest match is a failure naming the file and line. A token glued to a longer
word (``x<token>``) is not seen; the redaction covered every whole-word form
found at the time, and new records are written with ``~`` / ``<user>`` /
``<host>`` placeholders.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

# sha256(token) -> token length. Accounts, LAN addresses and host names of the
# operator's machines (redacted 2026-11-13), and the operator's first name
# (redacted 2026-11-20).
_FIRST_NAME_DIGEST = "0e1e847b6d1dfa0382c082a9850febd05bebad869f61e8c39e12992f9b87c0ff"
# Canonical public legal / package attribution files where the operator's legal
# name is intentionally declared (PR #221). All login-account, host-name and
# LAN-address digests remain forbidden in these files too; the first-name digest
# remains forbidden in every other tracked file.
_ATTRIBUTION_ALLOWED_PATHS: frozenset[str] = frozenset({"NOTICE", "pyproject.toml"})

FORBIDDEN_DIGESTS: dict[str, int] = {
    "1cdf92120cc9fd75e8fd07d7459b21227030acc96c19c8777dce130ad859ce71": 8,
    "c4bae0a25aacc7b82c55e64d64c816cd8e31a24a671cc1b1caf38f499835f3ad": 7,
    "7cfbb18a006ee085295121ce0139a59f4e8abde1beaaff2f1dfc80dd09eaf1e1": 5,
    "dd39ce1fea64ef386a915fc862bc287d57bb7629a960ebc69ec9b8f3a122299b": 12,
    "4a41fa5f84749be160db00f6a73370cfbcc4da931fa0053ed46b5d757cd46867": 14,
    "fbc3db768e89dbab8da11350faa84d0061545b7c653858f3fa6595302934c8df": 11,
    "037e406699771565d701ea9f793e936cc900e5c9620e1dcf6da0b7832ec5a07e": 11,
    _FIRST_NAME_DIGEST: 6,
    # The login account of the Linux machine that ran the 2026-12 batches
    # (redacted 2026-12-13, CI-green inc-4 E5 F-2: 69 records held it).
    "2989ed6e4e2e5225116b5453c9da403b174ae3655297ddd0acf95e698fa6a4fd": 14,
}


def _digests_for_path(
    rel: str, digests: dict[str, int] = FORBIDDEN_DIGESTS
) -> dict[str, int]:
    """Return the digest table applied to ``rel``: only the exact root legal /
    package attribution files omit ``_FIRST_NAME_DIGEST``; every other digest
    and every other path stays strictly enforced."""
    if rel in _ATTRIBUTION_ALLOWED_PATHS:
        return {k: v for k, v in digests.items() if k != _FIRST_NAME_DIGEST}
    return digests

_WORD = re.compile(rb"[A-Za-z0-9_.-]+")
_UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")


def text_bytes(data: bytes) -> bytes:
    """The bytes a token scan reads: a UTF-16 file (one opening with its byte
    order mark, as a Windows shell redirect writes it) decoded and re-encoded
    as UTF-8, anything else as it is. A listed token is ASCII, so it appears
    byte for byte in UTF-8 and every 8-bit encoding; only UTF-16 hides it
    behind interleaved NUL bytes (CI-green inc-4 E5 F-1)."""
    if data[:2] in _UTF16_BOMS:
        return data.decode("utf-16", "replace").encode("utf-8")
    return data


_SEPARATORS = b"-._"


def _separator_runs(word: bytes, lengths: set[int]) -> set[bytes]:
    """Return every run of ``word`` bounded by its edges or a ``-``, ``.`` or
    ``_``, keeping only the runs whose length is a listed token length."""
    starts = [0] + [i + 1 for i, byte in enumerate(word) if byte in _SEPARATORS]
    ends = [i for i, byte in enumerate(word) if byte in _SEPARATORS] + [len(word)]
    return {word[i:j] for i in starts for j in ends if j - i in lengths}


def find_forbidden_tokens(
    name: str, data: bytes, digests: dict[str, int]
) -> list[str]:
    """Return ``<name>:<line>`` for every word of ``data`` whose sha256 is listed."""
    lengths = set(digests.values())
    hits: list[str] = []
    for lineno, line in enumerate(data.splitlines(), 1):
        for match in _WORD.finditer(line):
            word = match.group()
            # A dotted, dashed or underscored word may hold the token as one run of
            # its parts (``ssh user@host`` splits on ``@``; ``pytest-of-<user>``,
            # ``<host>.lan``, ``<user>_backup`` and ``DESKTOP-XXXX.lan`` do not):
            # every run that starts and ends at a separator or the word's edge is
            # checked, so a listed token that itself holds a dash is still found
            # (CI-green inc-5 E5 F-1).
            parts = _separator_runs(word, lengths)
            # A Windows path or a host name may carry the token in capitals.
            for part in parts | {p.lower() for p in parts}:
                if len(part) in lengths and (
                    hashlib.sha256(part).hexdigest() in digests
                ):
                    hits.append(f"{name}:{lineno}")
    return hits


def _tracked_files() -> list[str]:
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=REPO_ROOT,
            capture_output=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("git ls-files is not available in this checkout")
    return [p for p in out.decode("utf-8", "replace").split("\0") if p]


def test_no_tracked_file_holds_a_private_token() -> None:
    files = _tracked_files()
    assert len(files) > 500, f"only {len(files)} tracked files: the scan would be vacuous"
    hits: list[str] = []
    for rel in files:
        path = REPO_ROOT / rel
        if not path.is_file():
            continue
        hits.extend(
            find_forbidden_tokens(
                rel, text_bytes(path.read_bytes()), _digests_for_path(rel)
            )
        )
    assert not hits, (
        "private account / host / LAN-address token in tracked files "
        f"(write ~, <user>, <host> instead): {sorted(set(hits))[:20]}"
    )


def test_the_scan_finds_a_listed_token_in_each_form() -> None:
    """Negative control: with a stand-in token listed, every spelling a record
    uses is reported, and an unlisted word is not."""
    token = b"zqfaketok"
    # A listed token may itself hold a dash, as a default Windows host name does.
    dashed = b"zq-fake-tok"
    digests = {hashlib.sha256(token).hexdigest(): len(token), hashlib.sha256(dashed).hexdigest(): len(dashed)}
    text = b"\n".join(
        [
            b"ssh zqfaketok@host",
            b"path /home/zqfaketok/work",
            b"C:\\Users\\zqfaketok\\Github",
            b"tmp/pytest-of-zqfaketok/x",
            b"clean line zqfaketoken",
            b"C:\\Users\\ZqFakeTok\\x",
            # CI-green inc-5 E5 F-1: a host name with its domain, an mDNS name,
            # and an account joined by underscores are one word to the scan.
            b"ping zqfaketok.local",
            b"ssh me@zqfaketok.example.org",
            b"backup_zqfaketok_x",
            b"clean zqfaketokx.lan and zq_faketok",
            b"ping zq-fake-tok.lan",
            b"backup_zq-fake-tok_x",
            b"ssh me@zq-fake-tok.example.org",
            b"clean zq-fake-toky.lan and x-zq-fake",
        ]
    )
    assert find_forbidden_tokens("f.txt", text, digests) == [
        "f.txt:1",
        "f.txt:2",
        "f.txt:3",
        "f.txt:4",
        "f.txt:6",
        "f.txt:7",
        "f.txt:8",
        "f.txt:9",
        "f.txt:11",
        "f.txt:12",
        "f.txt:13",
    ]


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_a_utf16_record_is_read_through_its_byte_order_mark(encoding: str) -> None:
    """Negative control (CI-green inc-4 E5 F-1): a listed token in a UTF-16
    file with its byte order mark is reported on its line; read raw, the same
    bytes hold no hit."""
    token = b"zqfaketok"
    digests = {hashlib.sha256(token).hexdigest(): len(token)}
    bom = b"\xff\xfe" if encoding == "utf-16-le" else b"\xfe\xff"
    data = bom + "clean line\r\nC:\\Users\\zqfaketok\\x\r\n".encode(encoding)
    assert find_forbidden_tokens("w.txt", data, digests) == []
    assert find_forbidden_tokens("w.txt", text_bytes(data), digests) == ["w.txt:2"]


def test_first_name_allowlist_is_scoped_to_attribution_files_only() -> None:
    """Negative control (PR #221): only root ``NOTICE`` and ``pyproject.toml``
    exempt ``_FIRST_NAME_DIGEST``; all machine/login/host/LAN digests stay
    enforced even in those files, and the first-name digest stays enforced in
    every other tracked path (including nested files with the same basename)."""
    assert _FIRST_NAME_DIGEST in FORBIDDEN_DIGESTS
    expected_non_name = {
        k: v for k, v in FORBIDDEN_DIGESTS.items() if k != _FIRST_NAME_DIGEST
    }
    for allowed in ("NOTICE", "pyproject.toml"):
        scoped = _digests_for_path(allowed)
        assert _FIRST_NAME_DIGEST not in scoped
        assert scoped == expected_non_name

    for disallowed in ("README.md", "LICENSE", "docs/NOTICE", "sub/pyproject.toml", ".dev-flow/run.log"):
        assert _digests_for_path(disallowed) == FORBIDDEN_DIGESTS

    # Even inside NOTICE, a login/host/LAN token is still caught.
    fake_login = b"zqfaketok"
    digests = {
        _FIRST_NAME_DIGEST: 6,
        hashlib.sha256(fake_login).hexdigest(): len(fake_login),
    }
    assert find_forbidden_tokens(
        "NOTICE", b"Copyright 2026\n/home/zqfaketok/src\n", _digests_for_path("NOTICE", digests)
    ) == ["NOTICE:2"]
