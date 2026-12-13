"""CI-green inc-1 — the test-shard selection and the root-only collection (tester, stage E4).

Summary:
    Black-box cases for the shard setting ``S19_TEST_SHARD`` read by the
    repository's own test session (``tests/conftest.py`` through
    ``tests/support/shard.py``) and for the ``testpaths`` setting of
    ``pyproject.toml``.  The session-level cases run real pytest sessions in
    subprocesses:

    * a *mini repository* under ``tmp_path``: a copy, made at test time, of
      the product's ``pyproject.toml``, ``tests/__init__.py``,
      ``tests/conftest.py`` and ``tests/support/`` plus a synthetic
      ``tests/test_syn.py``.  Its root directory is the folder that holds the
      copied conftest, so it is a repository-own session with stable test ids
      (``tests/test_syn.py::<name>``);
    * an *inner* pytester session whose conftest declares
      ``pytest_plugins = ['tests.conftest']`` (root directory = the pytester
      folder, not the repository root);
    * the real repository collection (collect-only, ``slow``).

    Every expected selection is computed in the test from CRC-32 of the
    UTF-8 test id; no residue is typed by hand.  The child environment is
    built per run: ``S19_TEST_SHARD`` is set or removed explicitly so an
    outer sharded session never leaks into a child.

Dependencies:
    Uses:
        - ``tests/support/shard.py`` (``parse_shard_setting``, ``select_shard``),
          imported inside the unit cases only
        - ``tests/conftest.py`` and ``pyproject.toml`` (copied, never edited)
    Used by:
        - the CI-green inc-1 E4 run (RED on base, GREEN on the tree)
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

REFUSAL_TEMPLATE = (
    "S19_TEST_SHARD must be <index>/<count> with 0 <= index < count <= 64, got {value}"
)

# The nine hostile settings of the refusal row; the 17-character one is
# otherwise a valid 0/4 (leading zeros), so only the length rule refuses it.
_SEVENTEEN = "0/" + "4".zfill(15)
HOSTILE_SETTINGS = [
    "",
    "4/4",
    "-1/4",
    "a/4",
    "1/0",
    "1/65",
    _SEVENTEEN,
    "1/4\n",
    "١/4",  # ARABIC-INDIC DIGIT ONE before /4
]
HOSTILE_IDS = [
    "empty",
    "index-equals-count",
    "negative-index",
    "letter",
    "zero-count",
    "count-65",
    "seventeen-chars",
    "trailing-newline",
    "arabic-indic-digit",
]


def _crc(nodeid: str) -> int:
    return zlib.crc32(nodeid.encode("utf-8"))


def _refusal(raw: str) -> str:
    return REFUSAL_TEMPLATE.format(value=repr(raw))


def _syn_names(per_residue: int, count: int = 4) -> list[str]:
    """Synthetic test names, ``per_residue`` for every CRC residue modulo ``count``
    of their id in the mini repository (``tests/test_syn.py::<name>``)."""
    picked: dict[int, list[str]] = {r: [] for r in range(count)}
    k = 0
    while any(len(v) < per_residue for v in picked.values()):
        name = f"test_s{k}"
        bucket = picked[_crc(f"tests/test_syn.py::{name}") % count]
        if len(bucket) < per_residue:
            bucket.append(name)
        k += 1
    return [name for r in range(count) for name in picked[r]]


def _mini_repo(root: Path, names: list[str]) -> Path:
    """A copy of the product's pytest setup with a synthetic suite of ``names``.

    Each synthetic test appends its own name to ``ran.txt`` beside the suite,
    so a run leaves on disk which tests ran."""
    (root / "tests").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "pyproject.toml", root / "pyproject.toml")
    shutil.copy2(REPO_ROOT / "tests" / "__init__.py", root / "tests" / "__init__.py")
    shutil.copy2(REPO_ROOT / "tests" / "conftest.py", root / "tests" / "conftest.py")
    shutil.copytree(
        REPO_ROOT / "tests" / "support",
        root / "tests" / "support",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    body = ["from pathlib import Path", "", "_RAN = Path(__file__).with_name('ran.txt')", ""]
    for name in names:
        body += [
            f"def {name}():",
            "    with _RAN.open('a', encoding='utf-8') as f:",
            f"        f.write('{name}\\n')",
            "",
        ]
    (root / "tests" / "test_syn.py").write_text("\n".join(body), encoding="utf-8")
    return root


def _child_env(shard: str | None, *, hashseed: str | None = None, first: Path | None = None) -> dict:
    env = dict(os.environ)
    env.pop("S19_TEST_SHARD", None)
    env.pop("PYTEST_ADDOPTS", None)
    env.pop("PYTEST_XDIST_WORKER", None)
    if shard is not None:
        env["S19_TEST_SHARD"] = shard
    if hashseed is not None:
        env["PYTHONHASHSEED"] = hashseed
    paths = ([str(first)] if first else []) + [str(REPO_ROOT)]
    env["PYTHONPATH"] = os.pathsep.join(paths)
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _run_pytest(cwd: Path, env: dict, *args: str, timeout: float = 300.0):
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _ran(root: Path) -> list[str]:
    ran = root / "tests" / "ran.txt"
    if not ran.exists():
        return []
    return sorted(ran.read_text(encoding="utf-8").split())


def _collected_ids(stdout: str) -> list[str]:
    """The test ids a ``--collect-only -q`` run printed, one per line, in order."""
    return [
        line
        for line in stdout.splitlines()
        if "::" in line and not line[:1].isspace() and not line.startswith(("=", "ERROR", "FAILED"))
    ]


# ---------------------------------------------------------------------------
# parse_shard_setting (unit)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(None, None), ("2/4", (2, 4)), ("0/1", (0, 1)), ("63/64", (63, 64))],
    ids=["absent", "two-of-four", "lowest", "highest"],
)
def test_parse_shard_setting_accepts_absent_and_valid(raw, expected) -> None:
    """R-TST.206/1, R-TST.207/1: no setting gives no shard; a valid setting
    gives (index, count), the bounds 0 and 64 included."""
    from tests.support.shard import parse_shard_setting

    assert parse_shard_setting(raw) == expected


@pytest.mark.parametrize("raw", HOSTILE_SETTINGS, ids=HOSTILE_IDS)
def test_parse_shard_setting_refuses_hostile_values(raw) -> None:
    """R-TST.207/2: each hostile value raises a usage error with the exact text,
    the value rendered as a quoted, escaped Python literal."""
    from tests.support.shard import parse_shard_setting

    assert len(_SEVENTEEN) == 17
    with pytest.raises(pytest.UsageError) as caught:
        parse_shard_setting(raw)
    assert str(caught.value) == _refusal(raw)


# ---------------------------------------------------------------------------
# select_shard (unit)
# ---------------------------------------------------------------------------


def test_select_shard_without_shard_keeps_every_test() -> None:
    """R-TST.206/2: no shard keeps every test of the repository's own session."""
    from tests.support.shard import select_shard

    nodeids = ["a::t1", "a::t2", "b::t3"]
    assert select_shard(nodeids, None, True) == [True, True, True]


def test_select_shard_outside_own_session_keeps_every_test() -> None:
    """R-TST.210/1: a session that is not the repository's own keeps every test
    whatever the shard; the ids are chosen so CRC selection would drop one."""
    from tests.support.shard import select_shard

    nodeids = ["x::a", "x::b"]
    assert any(_crc(n) % 4 != 0 for n in nodeids)
    assert select_shard(nodeids, (0, 4), False) == [True, True]


def test_select_shard_keeps_exactly_the_crc_residue() -> None:
    """R-TST.205/1: in the own session a test is kept by shard (i, n) exactly when
    CRC-32 of its UTF-8 id modulo n equals i; every id lands in one shard."""
    from tests.support.shard import select_shard

    nodeids = [f"tests/test_m.py::test_{k}[café-{k}]" for k in range(64)]
    for count in (1, 2, 4, 7, 64):
        owners = [0] * len(nodeids)
        for index in range(count):
            keep = select_shard(nodeids, (index, count), True)
            assert keep == [_crc(n) % count == index for n in nodeids], (index, count)
            owners = [o + int(k) for o, k in zip(owners, keep)]
        assert owners == [1] * len(nodeids), count


# ---------------------------------------------------------------------------
# The repository's own session (mini repository, subprocess)
# ---------------------------------------------------------------------------


def test_own_session_shard_runs_exactly_its_crc_residue(tmp_path) -> None:
    """R-TST.205/2: an own session under 1/4 runs exactly the synthetic tests whose
    CRC-32 id modulo 4 is 1, and the four shards together run each test once."""
    names = _syn_names(per_residue=2)
    ids = {name: f"tests/test_syn.py::{name}" for name in names}
    seen: list[str] = []
    for index in range(4):
        root = _mini_repo(tmp_path / f"shard{index}", names)
        result = _run_pytest(root, _child_env(f"{index}/4", first=root), "tests/test_syn.py")
        expected = sorted(n for n in names if _crc(ids[n]) % 4 == index)
        assert expected, index
        assert _ran(root) == expected, (index, result.stdout[-2000:], result.stderr[-2000:])
        assert result.returncode == 0, result.stdout[-2000:]
        seen += _ran(root)
    assert sorted(seen) == sorted(names)


def test_own_session_without_setting_runs_every_test(tmp_path) -> None:
    """R-TST.206/3: an own session with no shard setting runs 3/3 synthetic tests;
    one id has an odd CRC residue, so a count defaulted to 2 would drop it."""
    names = _syn_names(per_residue=1)[:3]
    assert any(_crc(f"tests/test_syn.py::{n}") % 2 for n in names)
    root = _mini_repo(tmp_path / "mini", names)
    result = _run_pytest(root, _child_env(None, first=root), "tests/test_syn.py")
    assert _ran(root) == sorted(names), (result.stdout[-2000:], result.stderr[-2000:])
    assert result.returncode == 0
    assert "3 passed" in result.stdout
    # T-13: no shard, no shard header.
    assert "S19_TEST_SHARD:" not in result.stdout


@pytest.mark.parametrize("raw", HOSTILE_SETTINGS, ids=HOSTILE_IDS)
def test_hostile_setting_stops_the_session_under_two_workers(tmp_path, raw) -> None:
    """R-TST.207/3: under ``-n 2`` each hostile setting stops the session before any
    test runs, exit 4, with the exact refusal text and no INTERNALERROR."""
    root = _mini_repo(tmp_path / "mini", _syn_names(per_residue=1))
    result = _run_pytest(root, _child_env(raw, first=root), "-n", "2", "tests/test_syn.py")
    output = result.stdout + result.stderr
    assert _ran(root) == [], output[-2000:]
    assert _refusal(raw) in result.stderr, output[-2000:]
    assert "INTERNALERROR" not in output
    assert result.returncode == 4, output[-2000:]


# A first result line: ``PASSED`` under ``-v``; under ``-q`` the progress line
# (one character per result, then the percentage).
_QUIET_PROGRESS = re.compile(r"^[.FEsxX]+\s+\[\s*\d+%\]$")


@pytest.mark.parametrize("workers", [None, "2"], ids=["serial", "two-workers"])
@pytest.mark.parametrize("verbosity", ["-v", "-q"])
def test_valid_setting_prints_the_shard_header_first(tmp_path, verbosity, workers) -> None:
    """R-TST.212/1 (serial), R-TST.212/2 (two workers), each at ``-v`` and at
    ``-q`` (CI-green inc-5, T-6, T-7, T-9): the line ``S19_TEST_SHARD: 2/4`` is
    printed exactly once, before the first test result."""
    root = _mini_repo(tmp_path / "mini", _syn_names(per_residue=1))
    args = [verbosity, "tests/test_syn.py"] + (["-n", workers] if workers else [])
    result = _run_pytest(root, _child_env("2/4", first=root), *args)
    lines = result.stdout.splitlines()
    header = [i for i, line in enumerate(lines) if line.strip() == "S19_TEST_SHARD: 2/4"]
    if verbosity == "-v":
        results = [i for i, line in enumerate(lines) if "PASSED" in line]
    else:
        results = [i for i, line in enumerate(lines) if _QUIET_PROGRESS.match(line.strip())]
    assert len(header) == 1, result.stdout[-3000:]
    assert results, result.stdout[-3000:]
    assert header[0] < results[0], result.stdout[-3000:]
    assert result.returncode == 0, result.stdout[-3000:]


# ---------------------------------------------------------------------------
# An inner session (root directory is not the repository root)
# ---------------------------------------------------------------------------


def test_inner_session_runs_every_test_under_a_shard(pytester, monkeypatch) -> None:
    """R-TST.210/2: an inner session that loads the repository conftest runs 2/2
    of its tests under ``0/4``; both ids have a non-zero CRC residue, so
    selection without the root check would drop both."""
    names = []
    k = 0
    while len(names) < 2:
        name = f"test_i{k}"
        if _crc(f"test_inner.py::{name}") % 4 != 0:
            names.append(name)
        k += 1
    pytester.makeconftest("pytest_plugins = ['tests.conftest']\n")
    (pytester.path / "test_inner.py").write_text(
        "".join(f"def {n}():\n    pass\n\n" for n in names), encoding="utf-8"
    )
    monkeypatch.setenv("S19_TEST_SHARD", "0/4")
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    monkeypatch.setenv("PYTHONPATH", str(REPO_ROOT))
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-v")
    assert pytester.path.resolve() != REPO_ROOT
    result.assert_outcomes(passed=2)
    for name in names:
        assert f"test_inner.py::{name} PASSED" in result.stdout.str()
    # R-TST.212 (CI-green inc-5, T-8): a session rooted elsewhere names no shard.
    assert "S19_TEST_SHARD:" not in result.stdout.str()


# ---------------------------------------------------------------------------
# testpaths: a bare collection from the root stays under tests/
# ---------------------------------------------------------------------------


def test_bare_collection_from_the_root_stays_under_tests(tmp_path) -> None:
    """R-TST.213/1 (exit 0 beside a foreign conftest), R-TST.213/2 (every id under
    tests/): a bare collect-only from the root of a copy of the product's
    pyproject ignores a gitignored folder holding its own tests package."""
    names = _syn_names(per_residue=1)
    root = _mini_repo(tmp_path / "mini", names)
    (root / ".gitignore").write_text("local_copy/\n", encoding="utf-8")
    foreign = root / "local_copy" / "x" / "tests"
    foreign.mkdir(parents=True)
    (foreign / "__init__.py").write_text("", encoding="utf-8")
    (foreign / "conftest.py").write_text("FOREIGN = True\n", encoding="utf-8")
    (foreign / "test_foreign.py").write_text("def test_foreign():\n    pass\n", encoding="utf-8")
    result = _run_pytest(root, _child_env(None, first=root), "--collect-only", "-q")
    ids = _collected_ids(result.stdout)
    assert result.returncode == 0, (result.stdout[-2000:], result.stderr[-2000:])
    assert ids, result.stdout[-2000:]
    assert [i for i in ids if not i.startswith("tests/")] == []
    assert sorted(ids) == sorted(f"tests/test_syn.py::{n}" for n in names)


# ---------------------------------------------------------------------------
# The real repository collection (slow: three full collect-only runs)
# ---------------------------------------------------------------------------


@pytest.mark.slow
def test_real_collection_shards_alike_under_two_hash_seeds() -> None:
    """R-TST.205/3: over the real collection, two unsharded collections under
    PYTHONHASHSEED 1 and 2 give the same ids; a 1/4 collection under seed 2
    gives exactly the seed-1 ids whose CRC-32 modulo 4 is 1; and the four
    selections at count 4 are pairwise disjoint and cover the collection.
    Marked ``slow``: three full collections take about 55 s on the laptop."""
    first = _run_pytest(REPO_ROOT, _child_env(None, hashseed="1"), "--collect-only", "-q")
    second = _run_pytest(REPO_ROOT, _child_env(None, hashseed="2"), "--collect-only", "-q")
    sharded = _run_pytest(REPO_ROOT, _child_env("1/4", hashseed="2"), "--collect-only", "-q")
    for run in (first, second, sharded):
        assert run.returncode == 0, (run.stdout[-2000:], run.stderr[-2000:])
    ids_1 = _collected_ids(first.stdout)
    ids_2 = _collected_ids(second.stdout)
    assert len(ids_1) > 1000
    assert ids_1 == ids_2
    assert _collected_ids(sharded.stdout) == [i for i in ids_1 if _crc(i) % 4 == 1]

    from tests.support.shard import select_shard

    owners = [0] * len(ids_1)
    for index in range(4):
        keep = select_shard(ids_1, (index, 4), True)
        owners = [o + int(k) for o, k in zip(owners, keep)]
    assert owners == [1] * len(ids_1)
