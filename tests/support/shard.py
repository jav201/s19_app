"""Test-suite sharding for CI (CI-green batch inc-1, R-TST.205..R-TST.207, R-TST.210).

The full suite no longer fits one CI job's time limit, so the ``tui-ci`` job
runs as a matrix of shard jobs. Each job sets ``S19_TEST_SHARD=<index>/<count>``
and runs only the tests whose CRC-32 of the test id, modulo ``count``, equals
``index``. CRC-32 (not ``hash``) keeps the split identical in every process,
whatever ``PYTHONHASHSEED`` is, so the shard jobs together run each test once.
"""
from __future__ import annotations

import re
import zlib
from typing import Optional

import pytest

#: The environment variable that carries the shard setting.
SHARD_ENV = "S19_TEST_SHARD"

#: The largest shard count the setting accepts.
MAX_SHARD_COUNT = 64

#: The longest shard setting accepted, in characters.
MAX_SETTING_LEN = 16

_SETTING_RE = re.compile(r"([0-9]+)/([0-9]+)")


def shard_refusal(raw: str) -> str:
    """Summary:
        Build the exact refusal text for a shard setting that is not accepted.

    Args:
        raw (str): The setting as read from the environment.

    Returns:
        str: ``S19_TEST_SHARD must be <index>/<count> with 0 <= index < count <= 64, got <value>``
        with ``<value>`` the quoted, escaped Python literal of ``raw``.

    Data Flow:
        - raw -> ``repr`` -> fixed message.

    Dependencies:
        Uses:
            - ``repr``
        Used by:
            - ``parse_shard_setting``

    Example:
        >>> shard_refusal("4/4")
        "S19_TEST_SHARD must be <index>/<count> with 0 <= index < count <= 64, got '4/4'"
    """
    return (
        f"{SHARD_ENV} must be <index>/<count> with 0 <= index < count <= "
        f"{MAX_SHARD_COUNT}, got {raw!r}"
    )


def parse_shard_setting(raw: Optional[str]) -> Optional[tuple[int, int]]:
    """Summary:
        Read the shard setting into ``(index, count)``, or refuse it.

    Args:
        raw (Optional[str]): The value of ``S19_TEST_SHARD``; ``None`` when unset.

    Returns:
        Optional[tuple[int, int]]: ``None`` when the variable is unset, else the
        ``(index, count)`` pair.

    Raises:
        pytest.UsageError: When the value is empty, longer than 16 characters,
            holds a control character, or is not ``<index>/<count>`` in ASCII
            digits with ``0 <= index < count <= 64``.

    Data Flow:
        - raw -> length and control-character checks -> ASCII full match -> range check.

    Dependencies:
        Uses:
            - ``shard_refusal``
        Used by:
            - ``tests/conftest.py::pytest_configure``

    Example:
        >>> parse_shard_setting("2/4")
        (2, 4)
    """
    if raw is None:
        return None
    if len(raw) > MAX_SETTING_LEN or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise pytest.UsageError(shard_refusal(raw))
    match = _SETTING_RE.fullmatch(raw)
    if match is None:
        raise pytest.UsageError(shard_refusal(raw))
    index, count = int(match.group(1)), int(match.group(2))
    if not 0 <= index < count <= MAX_SHARD_COUNT:
        raise pytest.UsageError(shard_refusal(raw))
    return index, count


def select_shard(
    nodeids: list[str], shard: Optional[tuple[int, int]], own_session: bool
) -> list[bool]:
    """Summary:
        Decide, per test id, whether this shard runs the test.

    Args:
        nodeids (list[str]): The collected test ids, in collection order.
        shard (Optional[tuple[int, int]]): The ``(index, count)`` pair, or ``None``.
        own_session (bool): True when the session's root is the repository root;
            an inner session (a pytester child) is never sharded.

    Returns:
        list[bool]: One flag per id, True when the test runs.

    Data Flow:
        - nodeid -> UTF-8 -> CRC-32 -> modulo count -> compare with index.

    Dependencies:
        Uses:
            - ``zlib.crc32``
        Used by:
            - ``tests/conftest.py::pytest_collection_modifyitems``

    Example:
        >>> select_shard(["a::t"], None, True)
        [True]
    """
    if shard is None or not own_session:
        return [True] * len(nodeids)
    index, count = shard
    return [zlib.crc32(nodeid.encode("utf-8")) % count == index for nodeid in nodeids]
