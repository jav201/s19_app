"""CI-green inc-4: the records identity sweep (R-HYG.9, R-HYG.10).

The repository is public, so no tracked text file of the records folder
(`.dev-flow/` as `git ls-files` lists it) may hold an operator account's home
path or pytest temp folder (R-HYG.9) or an operator name (R-HYG.10).

The operator names are read at run time from the operating system: the login
account from the user database (`pwd`), the host name from the socket layer.
They are never read from the home folder's name (a `HOME` ending in a common
word such as `home` would otherwise become a "name" and flood the sweep) and
never written into this file. The public runner account `runner` is excluded.
The one name written here is the account of batch-100's WSL runs: it is the
repository owner's public handle, present in every GitHub link, so only its two
path forms are read, never its bare name.

The matching rules are tested on tmp fixtures, with names given by the test,
independently of the real records; the two law guards sweep the real folder.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
from pathlib import Path

import pytest

try:  # POSIX user database; absent on Windows.
    import pwd
except ImportError:  # pragma: no cover - exercised only off POSIX
    pwd = None  # type: ignore[assignment]

REPO = Path(__file__).resolve().parents[1]
RECORDS = ".dev-flow"

#: The account of batch-100's WSL runs (`fix-3` evidence); its bare name is the
#: owner's public handle, so only its home path and pytest temp folder are leaks.
WSL_ACCOUNT = "jav201"

#: The GitHub runner image's public account: its home is the allowed path.
PUBLIC_RUNNER_ACCOUNT = "runner"

HOME_FORM = "home path of an operator account"
TEMP_FORM = "pytest temp folder of an operator account"
NAME_FORM = "operator name"

_TAIL = r"(?![A-Za-z0-9._-])"


def _short(value: str | None) -> str | None:
    """The first dot-separated label of a name, kept when 3+ chars long."""
    if not value:
        return None
    short = value.split(".")[0]
    return short if len(short) >= 3 else None


def login_account() -> str | None:
    """The login account of this process, from the OS user database."""
    if pwd is not None:
        return pwd.getpwuid(os.getuid()).pw_name
    try:  # pragma: no cover - off POSIX
        return os.getlogin()
    except OSError:  # pragma: no cover
        return None


def operator_names() -> dict[str, set[str]]:
    """The operator accounts (path forms) and operator names (bare word).

    Returns ``{"accounts": {...}, "names": {...}}``: the login account is both
    an account and a name; the host name is a name only; the WSL account is an
    account only. ``runner`` is never either, and nothing is read from ``HOME``.
    """
    excluded = {PUBLIC_RUNNER_ACCOUNT, WSL_ACCOUNT.lower()}
    login = _short(login_account())
    host = _short(socket.gethostname())
    names = {n for n in (login, host) if n and n.lower() not in excluded}
    accounts = {login} if login and login.lower() not in excluded else set()
    accounts.add(WSL_ACCOUNT)
    return {"accounts": accounts, "names": names}


def records_identity_sweep(
    root: Path, tracked: list[str], names: set[str], accounts: set[str]
) -> list[str]:
    """``<file>: <form>`` for each leak in each listed text file under root.

    A home path ``/home/<a>`` or a pytest temp folder ``pytest-of-<a>`` of an
    account ``<a>`` is one hit of its path form (R-HYG.9); each word-bounded
    operator name is one ``operator name`` hit (R-HYG.10), inside a path too:
    the login account's home path holds its name, and R-HYG.10 forbids the
    name in any form. A file holding a NUL byte or not decoding as UTF-8 is
    not text and is skipped. Matching ignores case.
    """
    path_forms = []
    for account in sorted(accounts):
        escaped = re.escape(account)
        path_forms.append((HOME_FORM, re.compile(rf"/home/{escaped}{_TAIL}", re.I)))
        path_forms.append((TEMP_FORM, re.compile(rf"pytest-of-{escaped}{_TAIL}", re.I)))
    name_forms = [
        re.compile(rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])", re.I)
        for name in sorted(names)
    ]
    hits: list[str] = []
    for rel in sorted(tracked):
        path = root / rel
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\x00" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        for form, pattern in path_forms:
            found = pattern.findall(text)
            hits += [f"{rel}: {form}"] * len(found)
        for pattern in name_forms:
            hits += [f"{rel}: {NAME_FORM}"] * len(pattern.findall(text))
    return hits


def tracked_records(repo: Path) -> list[str]:
    """Every path `git ls-files -- .dev-flow` lists in repo."""
    listed = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z", "--", RECORDS],
        capture_output=True,
        check=True,
    ).stdout.decode("utf-8")
    return [p for p in listed.split("\0") if p]


def _sweep_records() -> list[str]:
    tracked = tracked_records(REPO)
    assert tracked, f"git lists no tracked file under {RECORDS} in {REPO}"
    who = operator_names()
    return records_identity_sweep(REPO, tracked, who["names"], who["accounts"])


def _summary(hits: list[str]) -> str:
    files = sorted({hit.rsplit(": ", 1)[0] for hit in hits})
    return f"{len(hits)} hits in {len(files)} files: {files[:20]}"


# --- the law guards over the real records folder ----------------------------


def test_r_hyg_9_records_folder_holds_no_operator_home_or_temp_path() -> None:
    """R-HYG.9: 0 home paths and 0 pytest temp folders of an operator account
    in every tracked text file of the records folder."""
    hits = [h for h in _sweep_records() if not h.endswith(f": {NAME_FORM}")]
    assert hits == [], _summary(hits)


def test_r_hyg_10_records_folder_holds_no_operator_name() -> None:
    """R-HYG.10: 0 operator names, in any form, in every tracked text file of
    the records folder."""
    hits = [h for h in _sweep_records() if h.endswith(f": {NAME_FORM}")]
    assert hits == [], _summary(hits)


# --- the matching rules, on tmp fixtures with given names --------------------

_ACCOUNT = "opacct"  # a stand-in account; never a real one
_HOST = "opbox"  # a stand-in host name


def _write(root: Path, rel: str, content: bytes) -> str:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return rel


def _fixture_sweep(root: Path, files: dict[str, bytes]) -> list[str]:
    tracked = [_write(root, rel, data) for rel, data in files.items()]
    return records_identity_sweep(
        root, tracked, names={_ACCOUNT, _HOST}, accounts={_ACCOUNT, WSL_ACCOUNT}
    )


def test_r_hyg_9_home_path_of_the_login_account_is_one_hit(tmp_path: Path) -> None:
    """T-9: `cd /home/<account>/Github/s19_app` -> 1 home-path hit; the same
    text names the login account, so it is also 1 operator-name hit."""
    rel = ".dev-flow/b/run.txt"
    hits = _fixture_sweep(tmp_path, {rel: f"cd /home/{_ACCOUNT}/Github/s19_app\n".encode()})
    assert [h for h in hits if not h.endswith(f": {NAME_FORM}")] == [f"{rel}: {HOME_FORM}"]
    assert hits == [f"{rel}: {HOME_FORM}", f"{rel}: {NAME_FORM}"]


def test_r_hyg_9_pytest_temp_folder_of_the_login_account_is_one_hit(tmp_path: Path) -> None:
    """T-9: `/tmp/pytest-of-<account>/pytest-3` -> 1 temp-folder hit (and the
    login account's name inside it, 1 operator-name hit)."""
    rel = ".dev-flow/b/run.txt"
    hits = _fixture_sweep(tmp_path, {rel: f"/tmp/pytest-of-{_ACCOUNT}/pytest-3\n".encode()})
    assert [h for h in hits if not h.endswith(f": {NAME_FORM}")] == [f"{rel}: {TEMP_FORM}"]
    assert hits == [f"{rel}: {TEMP_FORM}", f"{rel}: {NAME_FORM}"]


def test_r_hyg_9_both_path_forms_of_the_wsl_account_are_hits(tmp_path: Path) -> None:
    """The WSL account's home path and temp folder are hits (fix-3 evidence)."""
    rel = ".dev-flow/b/wsl.txt"
    text = f"/home/{WSL_ACCOUNT}/s19_app\n/tmp/pytest-of-{WSL_ACCOUNT}/pytest-1\n"
    hits = _fixture_sweep(tmp_path, {rel: text.encode()})
    assert sorted(hits) == sorted([f"{rel}: {HOME_FORM}", f"{rel}: {TEMP_FORM}"])


def test_r_hyg_9_allowed_forms_are_not_hits(tmp_path: Path) -> None:
    """T-10: the runner's home, the redacted forms and `/home/end` -> 0 hits;
    the WSL account's bare name (a GitHub link) is not a hit either."""
    text = (
        "/home/runner/work\n<home>/Github\npytest-of-<user>\n/home/end\n"
        f"https://github.com/{WSL_ACCOUNT}/s19_app\n"
        f"/home/{_ACCOUNT}x/other\n"
    )
    assert _fixture_sweep(tmp_path, {".dev-flow/b/ok.md": text.encode()}) == []


def test_r_hyg_9_binary_and_non_utf8_files_are_skipped(tmp_path: Path) -> None:
    """A file holding a NUL byte or not decoding as UTF-8 is not text."""
    leak = f"/home/{_ACCOUNT}/x".encode()
    files = {
        ".dev-flow/b/blob.bin": leak + b"\x00",
        ".dev-flow/b/latin1.txt": leak + b"\xe9\xff",
        ".dev-flow/b/text.txt": leak,
    }
    assert _fixture_sweep(tmp_path, files) == [
        f".dev-flow/b/text.txt: {HOME_FORM}",
        f".dev-flow/b/text.txt: {NAME_FORM}",
    ]


def test_r_hyg_10_operator_name_and_host_name_are_hits(tmp_path: Path) -> None:
    """T-15's line `ran by <account> on Python 3.11` -> 1 name hit; the host
    name word-bounded -> 1 name hit; a longer word holding it -> 0."""
    rel = ".dev-flow/b/note.md"
    text = f"ran by {_ACCOUNT} on Python 3.11\nhost {_HOST.upper()}\n{_HOST}s and x{_ACCOUNT}\n"
    hits = _fixture_sweep(tmp_path, {rel: text.encode()})
    assert hits == [f"{rel}: {NAME_FORM}", f"{rel}: {NAME_FORM}"]


def test_r_hyg_9_only_files_git_tracks_are_swept(tmp_path: Path) -> None:
    """The guard reads what `git ls-files -- .dev-flow` lists: an untracked or
    out-of-folder file is not read; a tracked one is."""
    leak = f"cd /home/{_ACCOUNT}/s19_app\n".encode()
    _write(tmp_path, ".dev-flow/b/tracked.txt", leak)
    _write(tmp_path, ".dev-flow/b/untracked.txt", leak)
    _write(tmp_path, "docs/outside.txt", leak)
    git = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(git + ["init", "-q"], check=True)
    subprocess.run(git + ["add", ".dev-flow/b/tracked.txt", "docs/outside.txt"], check=True)
    tracked = tracked_records(tmp_path)
    assert tracked == [".dev-flow/b/tracked.txt"]
    hits = records_identity_sweep(tmp_path, tracked, set(), {_ACCOUNT})
    assert hits == [f".dev-flow/b/tracked.txt: {HOME_FORM}"]


def test_r_hyg_9_names_are_not_read_from_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """T-11: with `HOME` (and `USER`) a folder named `home`, `home` is neither
    an account nor a name; the names come from the user database and socket."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USER", "home")
    monkeypatch.setenv("USERNAME", "home")
    who = operator_names()
    assert "home" not in {n.lower() for n in who["names"] | who["accounts"]}
    expected_login = _short(login_account())
    if expected_login and expected_login.lower() not in {PUBLIC_RUNNER_ACCOUNT, WSL_ACCOUNT.lower()}:
        assert expected_login in who["names"] and expected_login in who["accounts"]
    host = _short(socket.gethostname())
    if host and host.lower() not in {PUBLIC_RUNNER_ACCOUNT, WSL_ACCOUNT.lower()}:
        assert host in who["names"] and host not in who["accounts"]
    leak = "/home/end and home and <home>/x\n".encode()
    tracked = [_write(tmp_path, ".dev-flow/b/h.txt", leak)]
    assert records_identity_sweep(tmp_path, tracked, who["names"], who["accounts"]) == []


def test_r_hyg_10_runner_and_wsl_account_are_never_bare_names(monkeypatch: pytest.MonkeyPatch) -> None:
    """A run as `runner` adds no account and no name; a run whose login is the
    WSL account keeps only that account's path forms."""

    class _Entry:
        def __init__(self, name: str) -> None:
            self.pw_name = name

    if pwd is None:  # pragma: no cover
        pytest.skip("POSIX user database absent")
    monkeypatch.setattr(socket, "gethostname", lambda: "box.example.org")
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: _Entry(PUBLIC_RUNNER_ACCOUNT))
    who = operator_names()
    assert who == {"accounts": {WSL_ACCOUNT}, "names": {"box"}}
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: _Entry(WSL_ACCOUNT))
    who = operator_names()
    assert who == {"accounts": {WSL_ACCOUNT}, "names": {"box"}}
