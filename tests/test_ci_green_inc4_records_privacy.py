"""CI-green inc-4: the records identity sweep (R-HYG.9, R-HYG.10).

The repository is public, so no tracked text file of the records folder
(`.dev-flow/` as `git ls-files` lists it) may hold an operator account's home
path or pytest temp folder (R-HYG.9) or an operator name (R-HYG.10).

The operator accounts and names are the tokens the repository's private-token
law lists by sha256 digest and length (`tests/test_no_private_tokens.py`,
`FORBIDDEN_DIGESTS`); the tokens themselves are never written here. Nothing is
read from the machine that runs the check (its login, host name or home
folder), so the verdict is the same on the operator's machine, on the public
runner and under any `HOME` (CI-green inc-4 E5 F-2, F-3). The one name written
here is the account of batch-100's WSL runs: it is the repository owner's public
handle, present in every GitHub link, so only its path forms are read, never its
bare name.

Every tracked file is read; none is skipped (E5 F-5). A UTF-16 file is decoded
through its byte order mark, and anything else is read as bytes, where an ASCII
token appears as it is in UTF-8 and in every 8-bit encoding (E5 F-1).

The matching rules are tested on tmp fixtures with stand-in tokens, independently
of the real records; the two law guards sweep the real folder.
"""

from __future__ import annotations

import functools
import hashlib
import re
import subprocess
from pathlib import Path

import pytest

from tests.test_no_private_tokens import FORBIDDEN_DIGESTS, text_bytes

REPO = Path(__file__).resolve().parents[1]
RECORDS = ".dev-flow"

#: The account of batch-100's WSL runs (`fix-3` evidence): the repository
#: owner's public handle, so only its path forms are operator forms.
WSL_ACCOUNT = "jav201"

HOME_FORM = "home path of an operator account"
TEMP_FORM = "pytest temp folder of an operator account"
NAME_FORM = "operator name"

# A home folder in the Linux, macOS, Windows and WSL-share spellings, then the
# account word; or a pytest temp folder, then the account word.
_PATH = re.compile(rb"(?:(/home/|/Users/|\\Users\\|\\home\\)|(pytest-of-))([A-Za-z0-9_.-]+)")
_WORD = re.compile(rb"[A-Za-z0-9_.-]+")


def _listed(word: bytes, digests: dict[str, int], lengths: frozenset[int]) -> bool:
    return len(word) in lengths and hashlib.sha256(word).hexdigest() in digests


def _account_of(word: bytes, digests: dict[str, int], lengths: frozenset[int], wsl: bytes) -> bool:
    """True when the word after a home or temp prefix is an operator account:
    listed by digest, or the WSL account (a sentence's closing dot is not part
    of it)."""
    for part in {word, word.rstrip(b".")}:
        if part.lower() == wsl or _listed(part, digests, lengths) or _listed(part.lower(), digests, lengths):
            return True
    return False


def records_identity_sweep(
    repo: Path, files: list[str], digests: dict[str, int], wsl_account: str = WSL_ACCOUNT
) -> list[str]:
    """`<file>: <form>` for every operator path form (R-HYG.9) and every word
    that is a listed token (R-HYG.10) in the files, each read through
    `text_bytes`; the WSL account's bare name is never a hit."""
    wsl = wsl_account.encode("ascii")
    lengths = frozenset(digests.values())
    hits: list[str] = []
    for rel in files:
        path = repo / rel
        if not path.is_file():
            continue
        data = text_bytes(path.read_bytes())
        for line in data.splitlines():
            for match in _PATH.finditer(line):
                if _account_of(match.group(3), digests, lengths, wsl):
                    hits.append(f"{rel}: {HOME_FORM if match.group(1) else TEMP_FORM}")
            for match in _WORD.finditer(line):
                word = match.group()
                parts = {word, *word.split(b"-")}
                if any(_listed(part, digests, lengths) for part in parts | {part.lower() for part in parts}):
                    hits.append(f"{rel}: {NAME_FORM}")
    return hits


def tracked_records(repo: Path) -> list[str]:
    """Every path `git ls-files -- .dev-flow` lists in repo."""
    listed = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z", "--", RECORDS],
        capture_output=True,
        check=True,
    ).stdout.decode("utf-8")
    return [p for p in listed.split("\0") if p]


@functools.lru_cache(maxsize=1)
def _sweep_records() -> list[str]:
    tracked = tracked_records(REPO)
    assert len(tracked) > 1000, f"git lists only {len(tracked)} records under {RECORDS}: the sweep would be vacuous"
    return records_identity_sweep(REPO, tracked, FORBIDDEN_DIGESTS)


def _summary(hits: list[str]) -> str:
    files = sorted({hit.rsplit(": ", 1)[0] for hit in hits})
    return f"{len(hits)} hits in {len(files)} files: {files[:20]}"


# --- the law guards over the real records folder ----------------------------


def test_r_hyg_9_records_folder_holds_no_operator_home_or_temp_path() -> None:
    """R-HYG.9/1: no tracked record holds an operator home path or temp folder."""
    hits = [h for h in _sweep_records() if h.endswith((HOME_FORM, TEMP_FORM))]
    assert hits == [], _summary(hits)


def test_r_hyg_10_records_folder_holds_no_operator_name() -> None:
    """R-HYG.10/1: no tracked record holds an operator name."""
    hits = [h for h in _sweep_records() if h.endswith(NAME_FORM)]
    assert hits == [], _summary(hits)


# --- the matching rules on fixtures -----------------------------------------

_TOKEN = b"opacctzq"  # a stand-in listed account; never a real one
_DIGESTS = {hashlib.sha256(_TOKEN).hexdigest(): len(_TOKEN)}
_WSL = "wslhandle"  # a stand-in WSL account


def _sweep(root: Path, files: dict[str, bytes]) -> list[str]:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return records_identity_sweep(root, sorted(files), _DIGESTS, _WSL)


def test_r_hyg_9_every_home_spelling_and_the_temp_folder_of_a_listed_account(tmp_path: Path) -> None:
    """R-HYG.9/2 (T-9): the Linux, macOS, Windows and WSL-share home spellings and the pytest temp folder of a
    listed account are each one path hit on their file; the account word is also an R-HYG.10 name hit."""
    lines = {
        "a.txt": b"cd /home/opacctzq/Github/s19_app\n",
        "b.txt": b"/Users/opacctzq/work\n",
        "c.txt": b"C:\\Users\\opacctzq\\Github\n",
        "d.txt": b"\\\\wsl.localhost\\Ubuntu\\home\\opacctzq\\x\n",
        "e.txt": b"/tmp/pytest-of-opacctzq/pytest-3/test_x0\n",
    }
    hits = _sweep(tmp_path, lines)
    paths = sorted(h for h in hits if not h.endswith(NAME_FORM))
    assert paths == [f"{c}.txt: {HOME_FORM}" for c in "abcd"] + [f"e.txt: {TEMP_FORM}"], paths
    assert sorted(h for h in hits if h.endswith(NAME_FORM)) == [f"{r}.txt: {NAME_FORM}" for r in "abcde"]


def test_r_hyg_9_the_wsl_account_path_forms_are_hits_and_its_bare_name_is_not(tmp_path: Path) -> None:
    """R-HYG.9/3: the WSL account's home path (also at a sentence end and on the WSL share) and temp folder are
    path hits; its bare name in a link is no hit of either law."""
    hits = _sweep(tmp_path, {
        "w.txt": b"ran in /home/wslhandle.\n\\\\wsl$\\Ubuntu\\home\\wslhandle\\s19\n/tmp/pytest-of-wslhandle/p0\n",
        "link.md": b"https://github.com/wslhandle/s19_app by wslhandle\n",
    })
    assert hits == [f"w.txt: {HOME_FORM}", f"w.txt: {HOME_FORM}", f"w.txt: {TEMP_FORM}"], hits


def test_r_hyg_9_allowed_forms_are_not_hits(tmp_path: Path) -> None:
    """R-HYG.9/4 (T-10): the public runner, the placeholders, prose `/home/end` and an unlisted account are no hits."""
    hits = _sweep(tmp_path, {
        "ok.txt": b"/home/runner/work <home>/Github pytest-of-<user> /home/end /home/Python /home/opacctzqx\n",
    })
    assert hits == [], hits


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_r_hyg_9_a_utf16_record_is_read_through_its_byte_order_mark(tmp_path: Path, encoding: str) -> None:
    """R-HYG.9/5 (E5 F-1): a UTF-16 record, as a Windows shell redirect writes it, is read: its home path and
    name are hits."""
    bom = b"\xff\xfe" if encoding == "utf-16-le" else b"\xfe\xff"
    hits = _sweep(tmp_path, {"w.txt": bom + "ok\r\nC:\\Users\\opacctzq\\x\r\n".encode(encoding)})
    assert hits == [f"w.txt: {HOME_FORM}", f"w.txt: {NAME_FORM}"], hits


def test_r_hyg_9_no_record_is_skipped_for_its_encoding(tmp_path: Path) -> None:
    """R-HYG.9/6 (E5 F-5): a cp1252 record and a record holding a NUL byte are read, not skipped."""
    hits = _sweep(tmp_path, {
        "cp.txt": "caf\u00e9 /home/opacctzq/x\n".encode("cp1252"),
        "nul.txt": b"a\x00b /home/opacctzq/y\n",
    })
    assert sorted(h for h in hits if h.endswith(HOME_FORM)) == [f"cp.txt: {HOME_FORM}", f"nul.txt: {HOME_FORM}"]


def test_r_hyg_9_only_files_git_tracks_are_swept(tmp_path: Path) -> None:
    """R-HYG.9/7: an untracked record is not in the swept list."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / RECORDS).mkdir()
    (tmp_path / RECORDS / "tracked.txt").write_bytes(b"clean\n")
    (tmp_path / RECORDS / "untracked.txt").write_bytes(b"/home/opacctzq/x\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", f"{RECORDS}/tracked.txt"], check=True)
    files = tracked_records(tmp_path)
    assert files == [f"{RECORDS}/tracked.txt"]
    assert records_identity_sweep(tmp_path, files, _DIGESTS, _WSL) == []


def test_r_hyg_10_a_listed_name_is_a_hit_alone_and_in_a_dashed_word(tmp_path: Path) -> None:
    """R-HYG.10/2: a listed name alone, after `@` in another case and inside a dashed word is a name hit (and a
    capitalised Windows home path a path hit); a longer word holding it is not."""
    hits = _sweep(tmp_path, {"n.txt": b"ran by opacctzq\nssh OpAcctZq@box\nbox-opacctzq-1\nopacctzqx\n"})
    assert hits == [f"n.txt: {NAME_FORM}"] * 3, hits
    assert _sweep(tmp_path, {"u.txt": b"C:\\Users\\OPACCTZQ\\x\n"}) == [f"u.txt: {HOME_FORM}", f"u.txt: {NAME_FORM}"]


def test_r_hyg_10_the_verdict_reads_nothing_from_the_running_machine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-HYG.10/3 (T-11, E5 F-2/F-3): with HOME a folder named `home`, USER and LOGNAME a common word, and the user
    database and host name answering common words, the sweep of a record full of those words finds nothing."""
    import os
    import socket

    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USER", "test")
    monkeypatch.setenv("LOGNAME", "test")
    monkeypatch.setattr(socket, "gethostname", lambda: "build")
    monkeypatch.setattr(os, "getlogin", lambda: "root")
    hits = _sweep(tmp_path, {"r.txt": b"home test build root runner user dev /home/test/x pytest-of-root\n"})
    assert hits == [], hits
