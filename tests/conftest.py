"""
Summary:
    Shared pytest fixtures and generator utilities that manufacture large, realistic
    S19, A2L, and MAC files for stress-loading the TUI end-to-end. The generators are
    also re-used by ``tests/generate_large_samples.py`` so developers can produce the
    same inputs outside pytest for manual TUI stress testing.

Dependencies:
    Used by:
        - Stress-load perf tests in ``tests/test_tui_app.py``
        - Developer entry-point ``tests/generate_large_samples.py``
"""

from __future__ import annotations

import hashlib
import os
import random
import re
import sys
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Optional

import pytest

pytest_plugins = ["pytester"]

from tests.support.timing import (  # noqa: E402
    pytest_runtest_makereport,
    pytest_terminal_summary,
)
from tests.support.shard import (  # noqa: E402
    SHARD_ENV,
    parse_shard_setting,
    select_shard,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SHARD_KEY = pytest.StashKey[Optional[tuple[int, int]]]()
_OWN_SESSION_KEY = pytest.StashKey[bool]()


def pytest_configure(config: pytest.Config) -> None:
    """Read ``S19_TEST_SHARD`` once per process (R-TST.207, R-TST.210).

    Runs in the xdist controller before any worker starts, so a refused value
    stops the session with its usage error (exit 4) instead of a worker crash.
    A session rooted elsewhere (a pytester child that loads this conftest) is
    marked as not the repository's own and is never sharded.
    """
    config.stash[_SHARD_KEY] = parse_shard_setting(os.environ.get(SHARD_ENV))
    config.stash[_OWN_SESSION_KEY] = Path(config.rootpath).resolve() == _REPO_ROOT


def pytest_collection_modifyitems(config: pytest.Config, items: list) -> None:
    """Keep only this shard's tests in the repository's own session (R-TST.205, R-TST.206)."""
    keep = select_shard(
        [item.nodeid for item in items],
        config.stash.get(_SHARD_KEY, None),
        config.stash.get(_OWN_SESSION_KEY, False),
    )
    if all(keep):
        return
    deselected = [item for item, flag in zip(items, keep) if not flag]
    items[:] = [item for item, flag in zip(items, keep) if flag]
    config.hook.pytest_deselected(items=deselected)


def pytest_sessionstart(session: pytest.Session) -> None:
    """Name the shard this session runs, before the first result (R-TST.212).

    Writes through the terminal reporter, which ``-q`` does not silence (pytest
    prints no report header at ``-q``). Nothing is written when unsharded, in a
    session rooted elsewhere, or without a terminal reporter.
    """
    config = session.config
    shard = config.stash.get(_SHARD_KEY, None)
    if shard is None or not config.stash.get(_OWN_SESSION_KEY, False):
        return
    reporter = config.pluginmanager.getplugin("terminalreporter")
    if reporter is None:
        return
    reporter.write_line(f"{SHARD_ENV}: {shard[0]}/{shard[1]}")

if TYPE_CHECKING:
    from s19_app.tui.changes import ChangeDocument
    from s19_app.tui.models import LoadedFile


# ---------------------------------------------------------------------------
# Suite-wide OS-clipboard isolation (batch-103 Inc 1a, R-PASTE.21; E3S-02,
# E3S-17, E3S-25). One place for every test file, Inc 1b's included: on a
# Windows host that is not an isolated clipboard the product's OS boundary
# is stood in, so no test opens a person's clipboard; the call-phase wrapper
# then fails the test that reached it. Off Windows this patches nothing.
# ---------------------------------------------------------------------------

from tests.support.b103_clipboard import (  # noqa: E402
    clipboard_isolated,
    host_platform,
)

#: The reason ``clipboard_isolated("windows")`` gave, when not isolated; ``""``
#: while isolated or off Windows.
_CLIP_ISOLATION_REASON = ""

#: ``nodeid -> [layer names]`` of OS-boundary attempts recorded by the
#: stand-ins during each test's call phase.
_CLIP_ISOLATION_ATTEMPTS: dict = {}


def _clipboard_nodeid() -> str:
    """The current test node id (``PYTEST_CURRENT_TEST`` during the call)."""
    return os.environ.get("PYTEST_CURRENT_TEST", "").split(" ")[0]


@pytest.fixture(scope="session", autouse=True)
def os_clipboard_isolation():
    """Stand in at the product's OS boundary on a non-isolated Windows host.

    Summary:
        When ``host_platform()`` is ``win32`` and
        :func:`clipboard_isolated("windows")` is ``False``, replaces the
        entries of ``os_clipboard_input._STRATEGIES`` /
        ``_WRITE_STRATEGIES`` (the only way ``read_os_clipboard`` /
        ``write_os_clipboard`` call the layers) and ``_system_powershell``
        with stand-ins that open nothing and record ``(layer, node id)``;
        on a real Windows host it also stands in at
        ``ctypes.windll.user32.OpenClipboard`` so a direct low-level Win32
        call opens nothing either (E3S-25). A stand-in passes through to
        the original only when that call cannot reach the OS (E3S-18).

    Data Flow:
        - Computes the isolation verdict once at session start and stores
          the reason for the call-phase wrapper.
        - Patches only on a non-isolated Windows host; yields; restores at
          session end. Never calls ``pytest.fail`` (session scope).

    Dependencies:
        Uses:
            - :func:`clipboard_isolated` / :func:`host_platform`
        Used by:
            - every test file (autouse); the ``pytest_runtest_call`` wrapper
              below reads its attempt record.
    """
    global _CLIP_ISOLATION_REASON
    _CLIP_ISOLATION_REASON = ""
    _CLIP_ISOLATION_ATTEMPTS.clear()
    if host_platform() != "win32":
        yield
        return
    ok, reason = clipboard_isolated("windows")
    if ok:
        yield
        return
    _CLIP_ISOLATION_REASON = reason

    import subprocess as _subprocess

    from s19_app.tui import os_clipboard_input as _mod

    real_run = _subprocess.run
    restored: list = []

    def _record(name: str) -> None:
        nodeid = _clipboard_nodeid()
        _CLIP_ISOLATION_ATTEMPTS.setdefault(nodeid, []).append(name)

    def _wrap(original, name: str, *, kind: str):
        """A stand-in that passes through when it cannot reach the OS."""

        def _standin(*args, **kwargs):
            if kind == "win32":
                if sys.platform != "win32":
                    return original(*args, **kwargs)
            elif _mod.subprocess.run is not real_run:
                return original(*args, **kwargs)
            _record(name)
            if kind == "write":
                return False
            return None

        return _standin

    new_read = []
    for name, reader in list(_mod._STRATEGIES):
        if name == "powershell":
            new_read.append((name, _wrap(reader, name, kind="powershell")))
        else:
            new_read.append((name, _wrap(reader, name, kind="win32")))
    restored.append(("_STRATEGIES", _mod._STRATEGIES))
    _mod._STRATEGIES = tuple(new_read)

    new_write = []
    for name, writer in list(_mod._WRITE_STRATEGIES):
        if name == "powershell":
            new_write.append((name, _wrap(writer, name, kind="powershell")))
        else:
            new_write.append((name, _wrap(writer, name, kind="win32")))
    restored.append(("_WRITE_STRATEGIES", _mod._WRITE_STRATEGIES))
    _mod._WRITE_STRATEGIES = tuple(new_write)

    original_system_powershell = _mod._system_powershell
    restored.append(("_system_powershell", original_system_powershell))
    _mod._system_powershell = _wrap(  # type: ignore[assignment]
        original_system_powershell, "system-powershell", kind="powershell"
    )

    # The OS boundary ``OpenClipboard`` (real Windows host only): a direct
    # low-level Win32 call opens nothing; the layer reads a held clipboard.
    boundary_restore = None
    try:
        import ctypes as _ctypes

        if hasattr(_ctypes, "windll"):
            user32 = _ctypes.windll.user32
            original_open = user32.OpenClipboard

            def _standin_open(hwnd):
                _record("win32-open")
                return 0

            user32.OpenClipboard = _standin_open  # type: ignore[attr-defined]
            boundary_restore = (user32, "OpenClipboard", original_open)
    except Exception:  # pragma: no cover - Linux has no windll
        pass

    try:
        yield
    finally:
        for attr, value in restored:
            setattr(_mod, attr, value)
        if boundary_restore is not None:
            obj, name, original = boundary_restore
            setattr(obj, name, original)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    """Fail the call phase (outcome ``failed``, never ``error``) when the
    isolation stand-ins recorded an OS-boundary attempt for this item."""
    _CLIP_ISOLATION_ATTEMPTS.pop(item.nodeid, None)
    yield
    attempts = _CLIP_ISOLATION_ATTEMPTS.get(item.nodeid)
    if attempts:
        pytest.fail(
            f"OS clipboard not isolated: {_CLIP_ISOLATION_REASON}; "
            f"attempted {sorted(set(attempts))}"
        )


# ---------------------------------------------------------------------------
# C8 (batch-100 Inc 9a, LLR-172.1): no test may touch the real per-user
# recent-sources store ``%LOCALAPPDATA%\s19_app\recent_sources.json``.
# ---------------------------------------------------------------------------


def _real_recent_store_folders(
    env, *, windows: Optional[bool] = None
) -> tuple[Path, ...]:
    """Return every real per-user recent-sources folder that must stay untouched (R-U2.12).

    On Windows: ``LOCALAPPDATA\\s19_app`` when set.
    On POSIX: both ``$XDG_STATE_HOME/s19_app`` (when set and valid absolute)
    and ``$HOME/.local/state/s19_app`` (when valid absolute and distinct),
    because ``HOME`` is intentionally left unpatched for test helpers.
    """
    is_win = (sys.platform == "win32") if windows is None else windows
    if is_win:
        lad = env.get("LOCALAPPDATA")
        return (Path(lad) / "s19_app",) if lad else ()
    def _clean_posix_base(value: str) -> bool:
        if not value.startswith("/") or value.startswith("//"):
            return False
        parts = PurePosixPath(value).parts
        return len(parts) >= 2 and ".." not in parts

    folders: list[Path] = []
    xdg = env.get("XDG_STATE_HOME", "")
    if _clean_posix_base(xdg):
        folders.append(Path(xdg) / "s19_app")
    home = env.get("HOME", "")
    if _clean_posix_base(home):
        home_folder = Path(home) / ".local" / "state" / "s19_app"
        if home_folder not in folders:
            folders.append(home_folder)
    return tuple(folders)


def _real_recent_folder_snapshot(folder: Path) -> tuple[Optional[str], Optional[frozenset]]:
    """Return ``(store_sha256_or_None, folder_names_or_None)`` without creating anything."""
    store = folder / "recent_sources.json"
    try:
        digest: Optional[str] = hashlib.sha256(store.read_bytes()).hexdigest()
    except OSError:
        digest = None
    try:
        names: Optional[frozenset] = frozenset(os.listdir(folder))
    except OSError:
        names = None
    return digest, names


def _real_store_digest(localappdata: Optional[str]) -> Optional[str]:
    """SHA-256 of the real store, or None when it (or the variable) is absent."""
    if not localappdata:
        return None
    store = Path(localappdata) / "s19_app" / "recent_sources.json"
    try:
        return hashlib.sha256(store.read_bytes()).hexdigest()
    except OSError:
        return None


def _real_store_folder_names(localappdata: Optional[str]) -> Optional[frozenset]:
    """The names in the real ``%LOCALAPPDATA%\\s19_app`` folder, or None when
    the folder (or the variable) is absent (E5 SEC9-7: a created folder or a
    left staging file changes this even when the store's digest does not)."""
    if not localappdata:
        return None
    try:
        return frozenset(os.listdir(Path(localappdata) / "s19_app"))
    except OSError:
        return None


def _real_cache_folder(env) -> Optional[Path]:
    """The real per-user A2L parse-cache folder for ``env`` (P-279 I3), or
    None when no base can be named. Mirrors the product's folder rule with
    nothing created: Windows ``LOCALAPPDATA``/s19_app/cache/a2l, else
    ``XDG_CACHE_HOME`` (absolute) or ``HOME``/.cache, then s19_app/a2l."""
    if os.name == "nt":
        lad = env.get("LOCALAPPDATA")
        return Path(lad) / "s19_app" / "cache" / "a2l" if lad else None
    xdg = env.get("XDG_CACHE_HOME", "")
    home = env.get("HOME", "")
    if xdg.startswith("/"):
        return Path(xdg) / "s19_app" / "a2l"
    if home.startswith("/"):
        return Path(home) / ".cache" / "s19_app" / "a2l"
    return None


def _real_cache_snapshot(folder: Optional[Path]) -> Optional[dict]:
    """``{name: (size, sha256)}`` of the real cache folder's files, or None
    when the folder (or the base) is absent. Reads only what is already
    there; an unreadable entry is recorded by name."""
    if folder is None or not folder.is_dir():
        return None
    snapshot: dict = {}
    for item in sorted(folder.iterdir()):
        try:
            data = item.read_bytes() if item.is_file() else b""
            snapshot[item.name] = (len(data), hashlib.sha256(data).hexdigest())
        except OSError:
            snapshot[item.name] = (-1, "")
    return snapshot


@pytest.fixture(scope="session", autouse=True)
def _recent_store_session_guard(tmp_path_factory: pytest.TempPathFactory):
    """Record the real store's SHA-256 (or its absence) before any test runs,
    point ``LOCALAPPDATA`` at a session temporary folder for every
    session/module/class-scoped fixture, and fail the session if the real
    store changed (LLR-172.1's one guard, LED .41). ``recent_store_path``
    reads the variable at call time (seam S9), so this takes effect."""
    real = os.environ.get("LOCALAPPDATA")
    before = _real_store_digest(real)
    names_before = _real_store_folder_names(real)
    real_recent_folders = _real_recent_store_folders(os.environ)
    recent_before = {
        folder: _real_recent_folder_snapshot(folder) for folder in real_recent_folders
    }
    cache_folder = _real_cache_folder(os.environ)
    cache_before = _real_cache_snapshot(cache_folder)
    patch = pytest.MonkeyPatch()
    patch.setenv("LOCALAPPDATA", str(tmp_path_factory.mktemp("lad-session")))
    patch.setenv("XDG_STATE_HOME", str(tmp_path_factory.mktemp("xdg-state-session")))
    patch.setenv("XDG_CACHE_HOME", str(tmp_path_factory.mktemp("xdg-session")))
    yield
    patch.undo()
    assert _real_cache_snapshot(cache_folder) == cache_before, (
        "the real per-user A2L parse-cache folder changed (names or bytes) "
        "during the test run (P-279 I3, R-A2L-CACHE.021): a test or fixture "
        "wrote or deleted a cache entry"
    )
    after = _real_store_digest(real)
    assert after == before, (
        "the real per-user recent-sources store under LOCALAPPDATA changed during "
        "the test run (C8 / LLR-172.1): a test or fixture wrote it"
    )
    names_after = _real_store_folder_names(real)
    assert names_after == names_before, (
        "the real LOCALAPPDATA\\s19_app folder was created, removed or changed its "
        f"names during the test run (C8 / SEC9-7): {names_before} -> {names_after}"
    )
    for folder, snap_before in recent_before.items():
        snap_after = _real_recent_folder_snapshot(folder)
        assert snap_after == snap_before, (
            f"the real per-user recent-sources folder {folder} changed during "
            f"the test run (R-U2.12 / C8): {snap_before} -> {snap_after}"
        )


@pytest.fixture(autouse=True)
def _recent_store_isolated(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Every test gets its own existing ``LOCALAPPDATA`` and ``XDG_STATE_HOME``
    folders (outside its ``tmp_path``, so no test's own folder listing changes;
    ``HOME`` stays unpatched). A test that needs another value overrides it with
    ``monkeypatch``."""
    lad = tmp_path_factory.mktemp("lad")
    xdg_state = tmp_path_factory.mktemp("xdg-state")
    monkeypatch.setenv("LOCALAPPDATA", str(lad))
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
    return lad


@pytest.fixture(autouse=True)
def _a2l_cache_base_isolated(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Every test gets its own existing ``XDG_CACHE_HOME`` folder (P-279 I3),
    outside its ``tmp_path`` for the same reason as ``LOCALAPPDATA`` above, so
    the A2L parse cache never reaches the real user cache. Its real path holds
    no repository marker and no ``.s19tool`` folder (R-A2L-CACHE.021 would
    refuse every cache test otherwise); an arm that needs a refusal makes the
    marker itself. A test needing another value overrides it with
    ``monkeypatch``."""
    base = tmp_path_factory.mktemp("xdg")
    real = base.resolve()
    for folder in (real, *real.parents):
        marked = [m for m in (".git", "pyproject.toml", "project.toml") if (folder / m).exists()]
        assert not marked and folder.name != ".s19tool", (
            f"the isolated cache base {real} sits inside a repository or work area ({folder}): "
            "set --basetemp to a folder with no such marker"
        )
    monkeypatch.setenv("XDG_CACHE_HOME", str(base))
    return base


@pytest.fixture(autouse=True)
def _gc_hygiene():
    """Hygiene only (R-A2L-REFRESH.053, DX-F3): after every test, re-enable
    and unfreeze the cycle collector so a test that disabled/froze it never
    leaks that state into the next one. Asserts nothing."""
    import gc

    yield
    gc.enable()
    gc.unfreeze()


# ---------------------------------------------------------------------------
# S19 generator
# ---------------------------------------------------------------------------


def _s19_checksum(byte_count: int, address: int, data: bytes, address_bytes: int) -> int:
    """Compute the S-record checksum (ones-complement of the byte sum)."""
    total = byte_count
    for shift in range(address_bytes):
        total += (address >> (8 * shift)) & 0xFF
    for value in data:
        total += value
    return (~total) & 0xFF


def _s19_data_record(address: int, data: bytes) -> str:
    """Format one S3 (32-bit address) data record."""
    address_bytes = 4
    byte_count = address_bytes + len(data) + 1  # address + data + checksum
    checksum = _s19_checksum(byte_count, address, data, address_bytes)
    return (
        f"S3{byte_count:02X}{address:08X}"
        + data.hex().upper()
        + f"{checksum:02X}"
    )


def _s19_header_record() -> str:
    """Emit an S0 header record carrying an arbitrary ASCII name."""
    header_bytes = b"STRESS"
    byte_count = 2 + len(header_bytes) + 1
    checksum = _s19_checksum(byte_count, 0, header_bytes, 2)
    return f"S0{byte_count:02X}0000{header_bytes.hex().upper()}{checksum:02X}"


def _s19_terminator() -> str:
    """Emit an S7 termination record (32-bit start address)."""
    address_bytes = 4
    byte_count = address_bytes + 1
    checksum = _s19_checksum(byte_count, 0, b"", address_bytes)
    return f"S7{byte_count:02X}{0:08X}{checksum:02X}"


def make_large_s19(
    path: Path,
    *,
    num_ranges: int = 200,
    bytes_per_range: int = 4096,
    base_address: int = 0x0800_0000,
    gap_bytes: int = 0x100,
    seed: int = 0,
) -> Path:
    """
    Summary:
        Write a deterministic, valid S19 file with ``num_ranges`` non-overlapping data
        ranges so the TUI must parse an S3-heavy image comparable to the user's >10 MB
        production workload.

    Args:
        path (Path): Output file path (overwritten if exists).
        num_ranges (int): Number of disjoint address ranges.
        bytes_per_range (int): Size of each range; must be a multiple of 16.
        base_address (int): Starting address of the first range.
        gap_bytes (int): Unused address gap between ranges; keeps ranges distinct.
        seed (int): Deterministic PRNG seed for data bytes.

    Returns:
        Path: The written file path.

    Data Flow:
        - Emit one S0 header.
        - For each range, walk 16 bytes at a time and emit one S3 record per chunk.
        - Emit one S7 terminator.

    Dependencies:
        Uses:
            - ``_s19_data_record`` / ``_s19_header_record`` / ``_s19_terminator``
        Used by:
            - ``large_s19`` fixture
            - ``tests/generate_large_samples.py`` CLI
    """
    if bytes_per_range % 16 != 0:
        raise ValueError("bytes_per_range must be a multiple of 16")
    rng = random.Random(seed)
    chunk_size = 16
    with path.open("w", encoding="ascii", newline="\n") as handle:
        handle.write(_s19_header_record() + "\n")
        current_base = base_address
        for _ in range(num_ranges):
            for offset in range(0, bytes_per_range, chunk_size):
                data = bytes(rng.randrange(0, 256) for _ in range(chunk_size))
                handle.write(_s19_data_record(current_base + offset, data) + "\n")
            current_base += bytes_per_range + gap_bytes
        handle.write(_s19_terminator() + "\n")
    return path


# ---------------------------------------------------------------------------
# A2L generator
# ---------------------------------------------------------------------------


def _a2l_measurement_block(name: str, address: int) -> str:
    return (
        f"    /begin MEASUREMENT {name}\n"
        f"      ECU_ADDRESS 0x{address:08X}\n"
        f"      DATA_SIZE 2\n"
        f"      LOWER_LIMIT 0\n"
        f"      UPPER_LIMIT 65535\n"
        f"      UNIT unit\n"
        f"      READ_ONLY\n"
        f"    /end MEASUREMENT\n"
    )


def _a2l_characteristic_block(name: str, address: int) -> str:
    return (
        f"    /begin CHARACTERISTIC {name}\n"
        f"      ECU_ADDRESS 0x{address:08X}\n"
        f"      LENGTH 4\n"
        f"      BYTE_ORDER LITTLE_ENDIAN\n"
        f"      FUNCTION FG\n"
        f"      CALIBRATABLE\n"
        f"    /end CHARACTERISTIC\n"
    )


def make_large_a2l(
    path: Path,
    *,
    num_measurements: int = 5000,
    num_characteristics: int = 1000,
    base_address: int = 0x0800_0000,
    in_memory_fraction: float = 0.7,
    memory_span_bytes: int = 200 * 4096,
    seed: int = 0,
) -> Path:
    """
    Summary:
        Write a minimally valid A2L file with a single MODULE, one MEMORY_SEGMENT,
        and the requested number of MEASUREMENT/CHARACTERISTIC blocks. Addresses are
        chosen so that ``in_memory_fraction`` of tags fall within the span covered
        by ``make_large_s19`` defaults and the rest land outside (out-of-range path).

    Args:
        path (Path): Output file path.
        num_measurements (int): Number of MEASUREMENT blocks.
        num_characteristics (int): Number of CHARACTERISTIC blocks.
        base_address (int): Start of the in-memory address span.
        in_memory_fraction (float): 0.0-1.0 ratio of tags that land in-image.
        memory_span_bytes (int): Size of the covered address span.
        seed (int): Deterministic PRNG seed for address jitter.

    Returns:
        Path: The written file path.

    Data Flow:
        - Walk the requested tag count, deterministically alternating in/out-of-memory.
        - Emit an ASAP2_VERSION header, PROJECT > MODULE > MOD_COMMON > MEMORY_SEGMENT.
        - Stream tag blocks one line at a time to avoid holding the whole file in RAM.

    Dependencies:
        Uses:
            - ``_a2l_measurement_block`` / ``_a2l_characteristic_block``
        Used by:
            - ``large_a2l`` fixture
            - ``tests/generate_large_samples.py``
    """
    rng = random.Random(seed)
    out_of_band_base = base_address + memory_span_bytes + 0x1000
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(
            "ASAP2_VERSION 1 71\n"
            "/begin PROJECT StressProject\n"
            "  /begin MODULE StressModule\n"
            "    /begin MOD_COMMON StressMod\n"
            "      BYTE_ORDER MSB_LAST\n"
            "      ALIGNMENT_BYTE 1\n"
            "    /end MOD_COMMON\n"
            f"    /begin MEMORY_SEGMENT main FLASH INTERN_FLASH EXTERN 0x{base_address:08X} 0x{memory_span_bytes:08X}\n"
            "    /end MEMORY_SEGMENT\n"
        )
        for i in range(num_measurements):
            if rng.random() < in_memory_fraction:
                address = base_address + (i * 4) % max(1, memory_span_bytes - 4)
            else:
                address = out_of_band_base + (i * 4)
            handle.write(_a2l_measurement_block(f"MEAS_{i:06d}", address))
        for i in range(num_characteristics):
            if rng.random() < in_memory_fraction:
                address = base_address + 2 + (i * 4) % max(1, memory_span_bytes - 8)
            else:
                address = out_of_band_base + 0x10000 + (i * 4)
            handle.write(_a2l_characteristic_block(f"CHAR_{i:06d}", address))
        handle.write("  /end MODULE\n/end PROJECT\n")
    return path


# ---------------------------------------------------------------------------
# MAC generator
# ---------------------------------------------------------------------------


def make_large_mac(
    path: Path,
    *,
    num_records: int = 32000,
    num_diagnostics: int = 13000,
    base_address: int = 0x0800_0000,
    memory_span_bytes: int = 200 * 4096,
    a2l_hit_ratio: float = 0.5,
    num_a2l_tags: int = 5000,
    seed: int = 0,
) -> Path:
    """
    Summary:
        Write a synthetic ``.mac`` file with ``num_records`` address records plus
        ``num_diagnostics`` intentionally malformed lines so the validation panel is
        exercised at production scale.

    Args:
        path (Path): Output file path.
        num_records (int): Number of TAG=hex lines to emit in total.
        num_diagnostics (int): Fraction of records replaced with malformed lines.
            Must be <= num_records.
        base_address (int): Start of the in-image address span.
        memory_span_bytes (int): Size of the in-image span for address mod.
        a2l_hit_ratio (float): 0.0-1.0 ratio of records whose names mirror A2L tags.
        num_a2l_tags (int): Expected measurement count in the companion A2L (used to
            build matching names for the hit fraction).
        seed (int): Deterministic PRNG seed.

    Returns:
        Path: The written file path.

    Data Flow:
        - Decide per-line whether to emit a valid record, an A2L-named record, or a
          diagnostic line (missing ``=`` or invalid hex).
        - Write one line at a time so the file size is bounded only by params.

    Dependencies:
        Used by:
            - ``large_mac`` fixture
            - ``tests/generate_large_samples.py`` CLI
    """
    if num_diagnostics > num_records:
        raise ValueError("num_diagnostics must be <= num_records")
    rng = random.Random(seed)
    diag_positions = set(rng.sample(range(num_records), k=num_diagnostics)) if num_diagnostics else set()
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("# Stress-generated MAC fixture\n")
        for i in range(num_records):
            if i in diag_positions:
                if i % 2 == 0:
                    handle.write(f"BAD_LINE_NO_EQUALS_{i}\n")
                else:
                    handle.write(f"BADHEX_{i}=not_hex_value\n")
                continue
            if rng.random() < a2l_hit_ratio and num_a2l_tags > 0:
                name = f"MEAS_{(i % num_a2l_tags):06d}"
                address = base_address + (i * 4) % max(1, memory_span_bytes - 4)
            else:
                name = f"MAC_TAG_{i:06d}"
                address = base_address + (i * 8) % max(1, memory_span_bytes - 4)
            handle.write(f"{name}=0x{address:08X}\n")
    return path


# ---------------------------------------------------------------------------
# Pytest fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def large_s19(tmp_path: Path) -> Path:
    """
    Summary:
        Write a small-but-representative S19 (200 ranges x 4 KB) to a temporary path
        so unit tests can exercise the real parser without multi-second I/O costs.
    """
    return make_large_s19(tmp_path / "stress.s19")


@pytest.fixture
def large_a2l(tmp_path: Path) -> Path:
    """Summary: Write a default-sized synthetic A2L fixture."""
    return make_large_a2l(tmp_path / "stress.a2l")


@pytest.fixture
def large_mac(tmp_path: Path) -> Path:
    """Summary: Write a default-sized synthetic MAC fixture."""
    return make_large_mac(tmp_path / "stress.mac")


@pytest.fixture
def large_project(tmp_path: Path) -> dict[str, Path]:
    """
    Summary:
        Produce S19, A2L, and MAC fixtures that share address conventions so
        coexistence and cross-artifact validation exercise realistic code paths.

    Returns:
        dict[str, Path]: ``{"s19": path, "a2l": path, "mac": path}``.
    """
    s19 = make_large_s19(tmp_path / "stress.s19")
    a2l = make_large_a2l(tmp_path / "stress.a2l")
    mac = make_large_mac(tmp_path / "stress.mac")
    return {"s19": s19, "a2l": a2l, "mac": mac}


# ---------------------------------------------------------------------------
# Cross-file incompatibility builders (LLR-007.2)
#
# Each builder produces the smallest deterministic input that triggers exactly
# one cross-file class not covered by ``large_project``. They follow the same
# style as ``make_large_s19/a2l/mac``: ``seed: int = 0`` default, programmatic
# content (no static fixture files on disk), and the same checksum/format
# helpers. These are intentionally tiny — the goal is "smallest input that
# triggers exactly one class", not stress.
# ---------------------------------------------------------------------------


def _intel_hex_data_record(address: int, data: bytes) -> str:
    """Format one Intel HEX type-00 (data) record with the trailing checksum."""
    byte_count = len(data)
    record_type = 0x00
    total = byte_count + ((address >> 8) & 0xFF) + (address & 0xFF) + record_type
    for value in data:
        total += value
    checksum = (-total) & 0xFF
    return (
        f":{byte_count:02X}{address:04X}{record_type:02X}"
        + data.hex().upper()
        + f"{checksum:02X}"
    )


def _intel_hex_eof_record() -> str:
    """Format the Intel HEX type-01 end-of-file record."""
    return ":00000001FF"


def make_overlap_s19_hex(
    tmp_path: Path,
    *,
    seed: int = 0,
) -> dict[str, Path]:
    """
    Summary:
        Build a tiny S19 file and a tiny Intel HEX file whose data ranges
        overlap on the same low-address window. The two artefacts disagree on
        the byte values written to the shared addresses, which is the
        S19/HEX overlap class (TC-062.a).

    Args:
        tmp_path (Path): Directory to write into (typically the pytest fixture).
        seed (int): Deterministic PRNG seed for the data bytes.

    Returns:
        dict[str, Path]: ``{"s19": path, "hex": path}``.

    Data Flow:
        - Emit one S19 S0 header, one S3 data record at 0x00001000, and an S7 terminator.
        - Emit one Intel HEX :10 data record at the same 0x1000 with different bytes,
          followed by the EOF marker.

    Dependencies:
        Uses:
            - ``_s19_data_record`` / ``_s19_header_record`` / ``_s19_terminator``
            - ``_intel_hex_data_record`` / ``_intel_hex_eof_record``
        Used by:
            - ``overlap_s19_hex`` fixture
    """
    rng = random.Random(seed)
    s19_path = tmp_path / "overlap.s19"
    hex_path = tmp_path / "overlap.hex"
    address = 0x0000_1000
    s19_bytes = bytes(rng.randrange(0, 256) for _ in range(16))
    hex_bytes = bytes(rng.randrange(0, 256) for _ in range(16))
    with s19_path.open("w", encoding="ascii", newline="\n") as handle:
        handle.write(_s19_header_record() + "\n")
        handle.write(_s19_data_record(address, s19_bytes) + "\n")
        handle.write(_s19_terminator() + "\n")
    with hex_path.open("w", encoding="ascii", newline="\n") as handle:
        handle.write(_intel_hex_data_record(address, hex_bytes) + "\n")
        handle.write(_intel_hex_eof_record() + "\n")
    return {"s19": s19_path, "hex": hex_path}


def make_duplicate_alias_mac(
    tmp_path: Path,
    *,
    seed: int = 0,
) -> Path:
    """
    Summary:
        Build a tiny MAC file with two distinct symbol names mapped to the
        same hex address (the duplicate-address alias class, TC-062.g).
        Under the default ``warn`` alias policy the validation engine emits a
        ``MAC_DUPLICATE_ADDRESS`` issue at WARNING severity.

    Args:
        tmp_path (Path): Directory to write into.
        seed (int): Reserved for parity with the other builders; the file
            content is fixed (deterministic regardless of seed) because
            duplicate-alias requires exact-address collision.

    Returns:
        Path: The written MAC file path.

    Dependencies:
        Used by:
            - ``duplicate_alias_mac`` fixture
    """
    del seed  # deterministic content; parameter retained for builder-style parity
    path = tmp_path / "dup_alias.mac"
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("# Duplicate-address alias fixture\n")
        handle.write("ALPHA=0x08000000\n")
        handle.write("BETA=0x08000000\n")
    return path


def make_corrupt_records(
    tmp_path: Path,
    *,
    seed: int = 0,
) -> dict[str, Path]:
    """
    Summary:
        Build small S19, A2L, and MAC files that each contain one intentionally
        corrupted record (parsed-record corruption class, TC-062.h):

        - S19: one valid S3 record plus a second record with a corrupted
          checksum byte. ``S19File`` collects the per-line error without
          aborting the load.
        - A2L: a malformed CHARACTERISTIC block missing its required
          ``ECU_ADDRESS`` line.
        - MAC: a line with invalid hex on the right-hand side.

    Args:
        tmp_path (Path): Directory to write into.
        seed (int): Deterministic PRNG seed for the valid S19 data bytes.

    Returns:
        dict[str, Path]: ``{"s19": path, "a2l": path, "mac": path}``.

    Dependencies:
        Uses:
            - ``_s19_data_record`` / ``_s19_header_record`` / ``_s19_terminator``
        Used by:
            - ``corrupt_records`` fixture
    """
    rng = random.Random(seed)
    s19_path = tmp_path / "corrupt.s19"
    a2l_path = tmp_path / "corrupt.a2l"
    mac_path = tmp_path / "corrupt.mac"

    valid_bytes = bytes(rng.randrange(0, 256) for _ in range(16))
    valid_record = _s19_data_record(0x0800_0000, valid_bytes)
    # Mutate the trailing checksum byte to force a checksum mismatch on the
    # second record while leaving every other field structurally valid.
    second_record = _s19_data_record(0x0800_0010, valid_bytes)
    bad_checksum = f"{(int(second_record[-2:], 16) ^ 0xFF):02X}"
    corrupted_record = second_record[:-2] + bad_checksum
    with s19_path.open("w", encoding="ascii", newline="\n") as handle:
        handle.write(_s19_header_record() + "\n")
        handle.write(valid_record + "\n")
        handle.write(corrupted_record + "\n")
        handle.write(_s19_terminator() + "\n")

    with a2l_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(
            "ASAP2_VERSION 1 71\n"
            "/begin PROJECT CorruptProject\n"
            "  /begin MODULE CorruptModule\n"
            "    /begin CHARACTERISTIC BAD_CHAR\n"
            # ECU_ADDRESS deliberately omitted — required field missing.
            "      LENGTH 4\n"
            "      BYTE_ORDER LITTLE_ENDIAN\n"
            "    /end CHARACTERISTIC\n"
            "  /end MODULE\n"
            "/end PROJECT\n"
        )

    with mac_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write("# Corrupt-record fixture\n")
        handle.write("BADHEX=not_a_hex_value\n")

    return {"s19": s19_path, "a2l": a2l_path, "mac": mac_path}


@pytest.fixture
def overlap_s19_hex(tmp_path: Path) -> dict[str, Path]:
    """
    Summary:
        Pair of S19 + Intel HEX files with overlapping data ranges (TC-062.a).
    """
    return make_overlap_s19_hex(tmp_path)


@pytest.fixture
def duplicate_alias_mac(tmp_path: Path) -> Path:
    """
    Summary:
        MAC file containing two symbol names mapped to the same hex address (TC-062.g).
    """
    return make_duplicate_alias_mac(tmp_path)


@pytest.fixture
def corrupt_records(tmp_path: Path) -> dict[str, Path]:
    """
    Summary:
        Trio of S19/A2L/MAC fixtures with one intentionally corrupted record each (TC-062.h).
    """
    return make_corrupt_records(tmp_path)


# ---------------------------------------------------------------------------
# Memory-change factory (batch-04, increments 1 + 2; evolved to the v2
# ``changes`` model at batch-07 E3b)
#
# Per requirements §5.4, ``memory_change_factory`` is the in-memory builder
# for the memory-change tests. Batch-04 built a ``MemoryChangeList``; the v2
# hex-first change system (batch-07) replaced that collection with
# ``ChangeDocument`` + ``ChangeEntry`` — the factory now returns a v2
# ``ChangeDocument`` holding ``"bytes"``-kind entries at the same pinned
# addresses, so the surviving assertions keep their exact values.
#
# The pinned addresses are chosen relative to the ``make_ranged_s19`` ranges
# below so the increment-2 validator lands the ``inside`` / ``partial`` /
# ``outside`` / gap-spanning verdicts deterministically.
#
#   make_ranged_s19 ranges (half-open):
#     range 1  [0x100, 0x180)   128 bytes
#     gap      [0x180, 0x200)   no image data
#     range 2  [0x200, 0x280)   128 bytes
#     post-last addresses are >= 0x280.
# ---------------------------------------------------------------------------


# The two disjoint, gap-separated ranges ``make_ranged_s19`` writes. Module
# level so a test can assert verdicts against the exact same boundaries the
# fixture produced.
RANGED_S19_RANGES: tuple[tuple[int, int], tuple[int, int]] = (
    (0x100, 0x180),  # range 1 — 128 bytes
    (0x200, 0x280),  # range 2 — 128 bytes; gap [0x180, 0x200) between them
)


# The overlap pair (requirements §5.4, finding Q-03) — two entries built at
# DISTINCT start addresses whose byte runs intersect: ranges [0x100, 0x108) and
# [0x104, 0x10C) overlap on [0x104, 0x108). Distinct ``address`` keys mean the
# LLR-001.3 identity rule does not collapse them, so the overlap warning is
# genuinely provoked in increment 2's TC-008.
MEMORY_OVERLAP_PAIR: tuple[tuple[int, int], tuple[int, int]] = (
    (0x100, 8),  # (address, run length)
    (0x104, 8),
)


def memory_change_factory(variant: str = "base") -> "ChangeDocument":
    """
    Summary:
        Build a v2 ``ChangeDocument`` of well-formed ``"bytes"``-kind entries
        for reuse across the memory-change model, validation and service
        tests. The ``variant`` argument selects which range-coupled outcome
        the document is shaped for, all against the
        :data:`RANGED_S19_RANGES` / ``make_ranged_s19`` ranges.

    Args:
        variant (str): Which document to build. One of:
            - ``"base"`` (default) — an ``inside``-sized entry plus the
              pinned overlap pair. Entry addresses ``[0x200, 0x100, 0x104]``.
              Under the v2 model the overlap pair is an intra-document
              collision (``CHG-COLLISION`` ERROR when validated, LLR-001.5).
            - ``"partial"`` — one entry ``0x178 len 0x10`` whose run starts
              inside range 1 and crosses its ``0x180`` end edge (``partial``).
            - ``"outside"`` — one entry ``0x190 len 8`` whose run falls wholly
              in the inter-range gap ``[0x180, 0x200)`` (``outside``).
            - ``"gap-spanning"`` — one entry ``0x170 len 0x100`` whose run
              starts in range 1, crosses the gap, and ends in range 2 — the
              single-``partial`` multi-range case.

    Returns:
        ChangeDocument: A valid ``kind="change"`` v2 envelope whose entries
        are in deterministic insertion order. Every entry carries the default
        ``UNVALIDATED_NO_IMAGE`` status; ``classify_containment`` stamps the
        real status against a loaded image.

    Data Flow:
        - Constructs an empty v2 envelope and appends ``ChangeEntry``
          instances in a fixed order so dependent tests can assert on that
          order.
        - The ``"base"`` overlap-pair entries sit at distinct addresses with
          intersecting runs — the v2 collision rule flags both.

    Dependencies:
        Uses:
            - ChangeDocument / ChangeEntry
        Used by:
            - TC-001..TC-008 (``test_memory_changelist.py`` /
              ``test_memory_validate.py``); the unified-file v2 rewrites.

    Example:
        >>> [e.address for e in memory_change_factory().entries]
        [512, 256, 260]
        >>> [e.address for e in memory_change_factory("partial").entries]
        [376]
    """
    from s19_app.tui.changes import ChangeDocument, ChangeEntry
    from s19_app.tui.changes.io import FORMAT_ID, FORMAT_VERSION

    document = ChangeDocument(
        format=FORMAT_ID,
        version=FORMAT_VERSION,
        kind="change",
        encoding="utf-8",
        value_mode="text",
    )

    def _add(address: int, run: list[int]) -> None:
        document.entries.append(ChangeEntry("bytes", address, tuple(run)))

    if variant == "base":
        # An entry sized to fall fully inside loaded range 2 (`inside`).
        _add(0x200, [0xDE, 0xAD, 0xBE, 0xEF])
        # The pinned overlap pair — distinct start addresses, intersecting runs.
        for address, run_length in MEMORY_OVERLAP_PAIR:
            _add(
                address,
                [(address + offset) & 0xFF for offset in range(run_length)],
            )
        return document
    if variant == "partial":
        # Starts inside range 1, runs past its 0x180 end edge.
        _add(0x178, [(0x178 + offset) & 0xFF for offset in range(0x10)])
        return document
    if variant == "outside":
        # Falls wholly in the inter-range gap [0x180, 0x200).
        _add(0x190, [(0x190 + offset) & 0xFF for offset in range(8)])
        return document
    if variant == "gap-spanning":
        # Starts in range 1, crosses the gap, ends in range 2 — one `partial`.
        _add(0x170, [(0x170 + offset) & 0xFF for offset in range(0x100)])
        return document
    raise ValueError(f"unknown memory_change_factory variant: {variant!r}")


def make_ranged_s19(
    path: Path,
    *,
    seed: int = 0,
) -> Path:
    """
    Summary:
        Write a tiny synthetic S19 file with two known, disjoint,
        gap-separated 128-byte address ranges, so the batch-04 memory-change
        validator can be exercised against a real loaded image rather than a
        hand-built range stub. The exact ranges are :data:`RANGED_S19_RANGES`.

    Args:
        path (Path): Output file path (overwritten if it exists).
        seed (int): Deterministic PRNG seed for the data bytes.

    Returns:
        Path: The written file path.

    Data Flow:
        - For each of the two ranges in :data:`RANGED_S19_RANGES`, walk the
          range 16 bytes at a time and emit one S3 data record per chunk, so
          ``S19File`` coalesces each range into one contiguous ``(start, end)``
          range with the documented inter-range gap left empty.
        - Emit one S7 terminator. No S0 header record is written: an S0
          carries a data payload at address 0, which would otherwise surface
          as a spurious third low ``(0, n)`` range; ``S19File`` parses a
          header-less file cleanly.

    Dependencies:
        Uses:
            - ``_s19_data_record`` / ``_s19_terminator``
        Used by:
            - ``ranged_s19`` fixture; TC-005, TC-006, TC-008
              (``test_memory_validate.py``).
    """
    rng = random.Random(seed)
    chunk_size = 16
    with path.open("w", encoding="ascii", newline="\n") as handle:
        for range_start, range_end in RANGED_S19_RANGES:
            for address in range(range_start, range_end, chunk_size):
                data = bytes(rng.randrange(0, 256) for _ in range(chunk_size))
                handle.write(_s19_data_record(address, data) + "\n")
        handle.write(_s19_terminator() + "\n")
    return path


@pytest.fixture
def ranged_s19(tmp_path: Path) -> "LoadedFile":
    """
    Summary:
        Load a :func:`make_ranged_s19` image through the real ``load_service``
        so the memory-change validator consumes the actual ``LoadedFile.ranges``
        snapshot — two disjoint ranges with a documented gap (TC-005/006/008).

    Returns:
        LoadedFile: The loaded snapshot; ``ranges`` is ``RANGED_S19_RANGES``.
    """
    from s19_app.core import S19File
    from s19_app.tui.services.load_service import build_loaded_s19

    s19_path = make_ranged_s19(tmp_path / "ranged.s19")
    s19 = S19File(str(s19_path))
    return build_loaded_s19(s19_path, s19, a2l_path=None, a2l_data=None)


# ---------------------------------------------------------------------------
# v2 change-file helper (batch-07 E3b — evolves the batch-04
# ``make_unified_file``)
#
# ``make_change_file`` writes a well-formed v2 change-set JSON file to a real
# path, using the production serializer ``serialize_change_document`` so the
# file on disk is exactly what the writer emits — not a hand-built JSON
# literal that could silently drift from the format contract.
# ---------------------------------------------------------------------------


def change_document_factory(variant: str = "clean") -> "ChangeDocument":
    """
    Summary:
        Build an in-memory v2 ``ChangeDocument`` for the write / round-trip
        tests.

    Args:
        variant (str): ``"clean"`` (default) builds a collision-free
            three-entry document — two ``"bytes"`` entries (the pinned
            ``DE AD BE EF`` run at 0x200 and a disjoint ``01 02`` run at
            0x110) plus one ``"string"`` entry (``"REV_C"`` at 0x300) — so
            both entry kinds ride every write test. Any
            :func:`memory_change_factory` variant name returns that
            factory's document instead.

    Returns:
        ChangeDocument: A valid ``kind="change"`` v2 envelope.

    Dependencies:
        Uses:
            - memory_change_factory
        Used by:
            - make_change_file; the TC-015/017/018 write tests
              (``test_unified_write.py``) and the round-trip tests
              (``test_unified_roundtrip.py``).
    """
    from s19_app.tui.changes import ChangeDocument, ChangeEntry
    from s19_app.tui.changes.io import FORMAT_ID, FORMAT_VERSION

    if variant != "clean":
        return memory_change_factory(variant)
    return ChangeDocument(
        format=FORMAT_ID,
        version=FORMAT_VERSION,
        kind="change",
        encoding="utf-8",
        value_mode="text",
        entries=[
            ChangeEntry("bytes", 0x200, (0xDE, 0xAD, 0xBE, 0xEF)),
            ChangeEntry("bytes", 0x110, (0x01, 0x02)),
            ChangeEntry(
                "string",
                0x300,
                tuple("REV_C".encode("utf-8")),
                value="REV_C",
            ),
        ],
    )


def make_change_file(
    path: Path,
    *,
    memory_variant: str = "clean",
) -> Path:
    """
    Summary:
        Write a well-formed v2 change-set JSON file to ``path`` using the
        production
        :func:`~s19_app.tui.changes.io.serialize_change_document` serializer,
        so the on-disk file is byte-identical to what the writer emits.

    Args:
        path (Path): Output file path (overwritten if it exists). The file is
            written directly with the serializer bytes — no work-area
            containment is applied here; this helper is for *read*-side tests
            that need a real, well-formed v2 file on disk.
        memory_variant (str): ``"clean"`` (default) writes a collision-free
            three-entry document (two ``"bytes"`` entries — the pinned
            ``DE AD BE EF`` run at 0x200 and a disjoint run at 0x110 — plus
            one ``"string"`` entry at 0x300), so a read collects **zero**
            issues. Any :func:`memory_change_factory` variant name writes
            that factory's document instead (note: ``"base"`` carries the
            overlap pair, so a read collects two ``CHG-COLLISION`` errors).

    Returns:
        Path: The written file path — a valid v2 ``s19app-changeset``
        document, addresses in the canonical ``"0x..."`` string form.

    Data Flow:
        - Build the ``ChangeDocument`` via :func:`change_document_factory`.
        - Serialize it with the production ``serialize_change_document`` and
          write the bytes to ``path``.

    Dependencies:
        Uses:
            - change_document_factory
            - serialize_change_document
        Used by:
            - The v2 unified-file read / round-trip rewrites
              (``test_unified_read.py`` / ``test_unified_roundtrip.py``).

    Example:
        >>> p = make_change_file(tmp_path / "cs.json")  # doctest: +SKIP
    """
    from s19_app.tui.changes.io import serialize_change_document

    document = change_document_factory(memory_variant)
    path.write_bytes(serialize_change_document(document))
    return path


# ---------------------------------------------------------------------------
# Change-file READ fixtures (batch-04, increment 6; re-pointed to the v2
# reader at batch-07 E3b)
#
# Per requirements §5.4, these helpers manufacture the adversarial files the
# read TCs feed to ``read_change_document``: malformed JSON and deeply-nested
# JSON (the RecursionError arm). Every file is synthetic and built in-test
# (constraint C-9). The fixtures write *crafted* JSON literals — not the
# production serializer — precisely because they must produce shapes the
# writer would never emit.
# ---------------------------------------------------------------------------


def make_malformed_unified_file(path: Path, *, variant: str = "truncated") -> Path:
    """
    Summary:
        Write a change-file path whose content is **not** a well-formed v2
        change-set document, for the ``MF-JSON-PARSE`` /
        ``MF-BAD-STRUCTURE`` read TCs (TC-020, TC-014).

    Args:
        path (Path): Output file path (overwritten if it exists).
        variant (str): Which malformed content to write. One of:
            - ``"truncated"`` (default) — a syntactically truncated JSON object
              (``{"format": "s19app-changeset", "entr``) — provokes a
              ``json.JSONDecodeError`` → ``MF-JSON-PARSE``.
            - ``"garbage"`` — non-JSON bytes (``not json at all {{{``) →
              ``MF-JSON-PARSE``.
            - ``"bare-list"`` — a well-formed JSON ``[]`` (non-object top
              level) → ``MF-BAD-STRUCTURE``.
            - ``"bare-int"`` — a well-formed JSON ``42`` → ``MF-BAD-STRUCTURE``.
            - ``"bare-string"`` — a well-formed JSON string → ``MF-BAD-STRUCTURE``.
            - ``"no-envelope"`` — a well-formed JSON object ``{"foo": 1}``
              with none of the five v2 metadata fields → the faulted-envelope
              outcome (one ERROR per missing field, zero entries — F-A-16).

    Returns:
        Path: The written file path.

    Data Flow:
        - Maps ``variant`` to a fixed byte payload and writes it verbatim.

    Dependencies:
        Used by:
            - TC-020 (``test_unified_rules.py``), TC-014 (``test_unified_read.py``).

    Example:
        >>> p = make_malformed_unified_file(tmp_path / "bad.json")  # doctest: +SKIP
    """
    payloads: dict[str, bytes] = {
        "truncated": b'{"format": "s19app-changeset", "entr',
        "garbage": b"not json at all {{{",
        "bare-list": b"[]",
        "bare-int": b"42",
        "bare-string": b'"just a string"',
        "no-envelope": b'{"foo": 1, "bar": 2}',
    }
    if variant not in payloads:
        raise ValueError(f"unknown make_malformed_unified_file variant: {variant!r}")
    path.write_bytes(payloads[variant])
    return path


def make_deeply_nested_unified_file(path: Path, *, depth: int = 120_000) -> Path:
    """
    Summary:
        Write a change-file path whose content is a JSON document nested deep
        enough to overflow the stdlib ``json`` parser's recursion and raise
        ``RecursionError`` — the TC-035 deeply-nested arm (v2: LLR-001.7's
        parse guard).

    Args:
        path (Path): Output file path (overwritten if it exists).
        depth (int): Nesting depth — the number of stacked JSON arrays. The
            default (120_000) is far past the stdlib parser's recursion limit
            on any platform, so the reader's ``RecursionError`` catch is
            genuinely exercised. The file itself stays tiny (a few hundred KB).

    Returns:
        Path: The written file path. The content is ``[[[...]]]`` — ``depth``
        open brackets, then ``depth`` close brackets — well-formed JSON that
        the stdlib parser cannot decode without overflowing its recursion.

    Data Flow:
        - Writes ``depth`` ``[`` characters, then ``depth`` ``]`` characters.

    Dependencies:
        Used by:
            - TC-035 (``test_unified_read.py``).

    Example:
        >>> p = make_deeply_nested_unified_file(tmp_path / "deep.json")  # doctest: +SKIP
    """
    path.write_bytes(b"[" * depth + b"]" * depth)
    return path


# ---------------------------------------------------------------------------
# Batch-35 canonical report bytes (shared on third use — reviewer carry)
# ---------------------------------------------------------------------------

#: Placeholder replacing every spelling of the per-run pytest tmp root
#: inside canonical report bytes (LLR-054.4/055.3 canonical form).
RUN_ROOT_TOKEN = b"<RUN-ROOT>"

#: Placeholder a report golden holds in place of the tool version
#: (batch-101 Inc 2, US-TST-5): canonicalization puts the package's
#: version, as ``s19_app.version`` gives it at call time, in its place.
TOOL_VERSION_TOKEN = b"<TOOL-VERSION>"

#: A run-root path span: the token plus its path remainder, stopping at the
#: delimiters the reports place around paths (whitespace, backtick, quote,
#: pipe, closing paren/bracket) — separator normalization applies ONLY
#: inside these spans, never to report content.
_RUN_ROOT_SPAN_RE = re.compile(rb"<RUN-ROOT>[^\s`\"'|)\]]*")


def canonical_report_bytes(raw: bytes, run_root: Optional[Path] = None) -> bytes:
    """
    Summary:
        Map report bytes to the canonical form of the LLR-054.4/055.3
        byte-identity pin: platform newline translation undone (CRLF -> LF),
        every spelling of the per-run pytest tmp root replaced by
        ``<RUN-ROOT>``, path separators normalized to ``/`` ONLY inside
        run-root path spans, and the golden's ``TOOL_VERSION_TOKEN``
        (``<TOOL-VERSION>``) replaced by ``s19_app.version.__version__`` read
        at call time — other content bytes are never rewritten, and a
        produced report holds no token, so its printed version is kept. The single
        shared home for the report byte-identity canonical form (batch-41
        consolidated the two former ``_canonical_report_bytes`` copies in
        ``tests/test_before_after_report.py`` and
        ``tests/test_tui_report_seam.py`` onto this helper).

    Args:
        raw (bytes): Report bytes as read from disk (a freshly written
            report, or a stored golden).
        run_root (Optional[Path]): The per-run root whose spellings are
            tokenized; ``None`` for stored goldens (already tokenized at
            capture time — the CRLF undo and the version token apply).

    Returns:
        bytes: The canonical byte form compared by the byte-identity ATs.

    Data Flow:
        - written report bytes + per-run root -> canonical bytes; equality
          of two canonical forms IS the byte-identity gate.

    Dependencies:
        Uses:
            - RUN_ROOT_TOKEN
            - TOOL_VERSION_TOKEN
            - s19_app.version.__version__
        Used by:
            - tests/test_before_after_report.py (AT-054b)
            - tests/test_tui_report_seam.py (AT-055b)
            - tests/test_tui_report_filter_surface.py (AT-056c/AT-056e)

    Example:
        >>> canonical_report_bytes(b"a\r\nb") == b"a\nb"
        True
    """
    data = raw.replace(b"\r\n", b"\n")
    if run_root is not None:
        forms = {str(run_root), str(run_root.resolve())}
        for form in sorted(forms, key=len, reverse=True):
            data = data.replace(form.encode("utf-8"), RUN_ROOT_TOKEN)
    data = _RUN_ROOT_SPAN_RE.sub(
        lambda match: match.group(0).replace(b"\\", b"/"), data
    )
    if run_root is not None:
        _assert_no_host_path_residue(data, run_root)
    from s19_app.version import __version__ as _tool_version

    data = data.replace(TOOL_VERSION_TOKEN, _tool_version.encode("utf-8"))
    return data


#: Host-path shapes that must never survive tokenization (batch-62 A-16).
#: The drive-letter pattern carries a lookbehind so an alphanumeric-prefixed
#: ``x:`` is not read as a drive letter. It can only NARROW the guard, never
#: broaden it, so it is safe either way — but the independent review could not
#: reproduce a case where it changes the outcome, so this is a precaution, not a
#: demonstrated fix. Making that claim load-bearing needs its own counterfactual.
_HOST_PATH_RESIDUE = (
    re.compile(rb"(?<![A-Za-z0-9])[A-Za-z]:[\\/]"),
    re.compile(rb"[\\/]Users[\\/]"),
    # Mode-A escaping renders a POSIX path as ``\/home\/…``, so a literal
    # ``/home/`` never matched an ESCAPED leak: Windows and macOS shapes were
    # covered, Linux was not. It matters more now that batch-62 withdrew D-11
    # and a project report carries unredacted host paths in ``issue.message``.
    re.compile(rb"[\\/]?home[\\/]"),
)


def _assert_no_host_path_residue(data: bytes, run_root: Path) -> None:
    """Fail if an operator path survived canonicalization (batch-62 A-16).

    Summary:
        R-1 is the batch's highest-risk item: escaping a path before it reaches
        the file makes the raw-byte substitution above MISS, and an absolute
        operator path is then baked into a golden and committed. The mitigation
        used to be a single assertion in a single AT.

        Putting the check HERE makes every byte-identity consumer inherit it —
        detection over prevention. It costs four lines and it cannot be
        forgotten by the next batch that adds a path field.

        Only applied when ``run_root`` is given: a stored golden is compared
        with ``run_root=None`` and is the very artifact this protects, so
        asserting on it would be circular.

    Args:
        data (bytes): The already-tokenized report bytes.
        run_root (Path): The per-run root that was substituted.

    Raises:
        AssertionError: If a drive letter or home-directory shape survived.

    Dependencies:
        Used by:
            - canonical_report_bytes
    """
    for pattern in _HOST_PATH_RESIDUE:
        match = pattern.search(data)
        if match:
            line = next(
                (ln for ln in data.split(b"\n") if match.group(0) in ln), b""
            )
            raise AssertionError(
                "A-16: a host path survived canonicalization — an operator "
                f"path is about to be compared or committed. Matched "
                f"{match.group(0)!r} in: {line[:160]!r} (run_root={run_root})"
            )
